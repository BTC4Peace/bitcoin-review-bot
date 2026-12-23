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
    ExtraEdit,
    apply_extra_edits,
    apply_hunk_resolutions,
    cherry_pick_with_auto_resolve,
    inspect_unmerged_files,
    parse_diff3_hunks,
    parse_resolver_json,
    parse_resolver_response,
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
            self.assertEqual(res.total_commits, 4)
            self.assertFalse(res.used_extra_edits)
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
                self.assertEqual(res.conflict_files, (p_path,))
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

    def test_code_move_same_file_extra_edits_reproduces_35911_and_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            work.mkdir()

            filler = "".join(f"// line {i}\n" for i in range(1, 25))
            c0_fuzz = (
                "// top\n"
                "// pragma_slot\n"
                + filler
                + "extern \"C\" int LLVMFuzzerInitialize() {\n"
                "    InitFuzz();\n"
                "    return 0;\n"
                "}\n"
            )
            c0 = _init_repo(repo, {"src/test/fuzz/fuzz.cpp": c0_fuzz, "doc/other.txt": "keep\n"})

            # Upstream prerequisite adds #ifdef FUZZ_MSAN inside LLVMFuzzerInitialize (not on target c0)
            c_prereq_fuzz = (
                "// top\n"
                "// pragma_slot\n"
                + filler
                + "extern \"C\" int LLVMFuzzerInitialize() {\n"
                "    InitFuzz();\n"
                "#ifdef FUZZ_MSAN\n"
                "    __msan_unpoison();\n"
                "#endif\n"
                "    return 0;\n"
                "}\n"
            )
            c_prereq = _git_commit(repo, {"src/test/fuzz/fuzz.cpp": c_prereq_fuzz}, "Add FUZZ_MSAN")

            # Upstream PR #35911 moves LLVMFuzzerInitialize up into pragma_slot and deletes bottom copy
            c_move_fuzz = (
                "// top\n"
                "#pragma GCC diagnostic push\n"
                "extern \"C\" int LLVMFuzzerInitialize() {\n"
                "    InitFuzz();\n"
                "#ifdef FUZZ_MSAN\n"
                "    __msan_unpoison();\n"
                "#endif\n"
                "    return 0;\n"
                "}\n"
                "#pragma GCC diagnostic pop\n"
                + filler
            )
            c_move = _git_commit(
                repo,
                {"src/test/fuzz/fuzz.cpp": c_move_fuzz},
                "refactor: pragma around build-dependant missing noreturn",
            )

            # 1. Valid same-file extra_edit removes smuggled FUZZ_MSAN block cleanly
            good_resp = json.dumps(
                {
                    "abort": False,
                    "reason": "",
                    "resolutions": [
                        {
                            "id": "hunk_0",
                            "replacement": "",
                            "rationale": "Removed moved definition from old location.",
                        }
                    ],
                    "extra_edits": [
                        {
                            "file": "src/test/fuzz/fuzz.cpp",
                            "old_text": "    InitFuzz();\n#ifdef FUZZ_MSAN\n    __msan_unpoison();\n#endif\n    return 0;\n",
                            "new_text": "    InitFuzz();\n    return 0;\n",
                            "rationale": "Dropped unmerged FUZZ_MSAN block smuggled by moved function.",
                        }
                    ],
                }
            )
            parsed = parse_resolver_response(good_resp)
            self.assertEqual(len(parsed.extra_edits), 1)

            backend = _FakeResolverBackend(
                lambda req: StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake",
                    body=good_resp,
                    usage=TokenUsage(prompt=50, completion=30, total=80),
                    elapsed_s=0.4,
                    rounds_used=2,
                    help_wanted=False,
                    ok=True,
                )
            )
            res = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_prereq,
                head_sha=c_move,
                target_base_sha=c0,
                backend=backend,
                work_dir=work,
            )
            self.assertTrue(res.ok, res.error)
            self.assertEqual(res.conflict_files, ("src/test/fuzz/fuzz.cpp",))
            self.assertEqual(res.resolved_commits, 1)
            self.assertEqual(res.total_commits, 1)
            self.assertTrue(res.used_extra_edits)
            final_text = (repo / "src/test/fuzz/fuzz.cpp").read_text(encoding="utf-8")
            self.assertIn("#pragma GCC diagnostic push", final_text)
            self.assertIn("LLVMFuzzerInitialize()", final_text)
            self.assertNotIn("FUZZ_MSAN", final_text)
            self.assertEqual(final_text.count("LLVMFuzzerInitialize"), 1)
            self.assertTrue(any("extra_edit(src/test/fuzz/fuzz.cpp)" in r for r in res.rationales))

            # 2. Targeting a non-conflicted file MUST bail out
            bad_file_resp = json.dumps(
                {
                    "abort": False,
                    "resolutions": [{"id": "hunk_0", "replacement": ""}],
                    "extra_edits": [
                        {
                            "file": "doc/other.txt",
                            "old_text": "keep",
                            "new_text": "pwned",
                        }
                    ],
                }
            )
            res_bad_file = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_prereq,
                head_sha=c_move,
                target_base_sha=c0,
                backend=_FakeResolverBackend(
                    lambda req: StageResult(
                        stage_name=req.stage_name,
                        backend_name="agy_cli",
                        model="fake",
                        body=bad_file_resp,
                        usage=TokenUsage(),
                        elapsed_s=0.1,
                        rounds_used=1,
                        help_wanted=False,
                        ok=True,
                    )
                ),
                work_dir=work,
            )
            self.assertFalse(res_bad_file.ok)
            self.assertIn("non-conflicted file", res_bad_file.error.lower())

            # 3. Direct apply_extra_edits guardrails: missing, duplicate, too many edits, too many lines, markers
            with self.assertRaises(ConflictBailout):
                apply_extra_edits("f.cpp", "a\nb\n", [ExtraEdit("f.cpp", "missing", "x")])
            with self.assertRaises(ConflictBailout):
                apply_extra_edits("f.cpp", "dup\ndup\n", [ExtraEdit("f.cpp", "dup", "x")])
            with self.assertRaises(ConflictBailout):
                apply_extra_edits(
                    "f.cpp",
                    "a\nb\nc\n",
                    [
                        ExtraEdit("f.cpp", "a", "1"),
                        ExtraEdit("f.cpp", "b", "2"),
                        ExtraEdit("f.cpp", "c", "3"),
                    ],
                )
            with self.assertRaises(ConflictBailout):
                big = "".join(f"L{i}\n" for i in range(45))
                apply_extra_edits("f.cpp", big, [ExtraEdit("f.cpp", big, "small\n")])
            with self.assertRaises(ConflictBailout):
                apply_extra_edits("f.cpp", "a\n", [ExtraEdit("f.cpp", "a\n", "<<<<<<< HEAD\nb\n")])

    def test_resolve_mode_skips_markdown_sanitization_and_line_trimmed_fallback(self) -> None:
        from unittest import mock
        from bitcoin_review_bot.backends.agy_cli import AgyCliBackend
        from bitcoin_review_bot.backends.deepseek_api import DeepSeekApiBackend
        from bitcoin_review_bot.config import BackendConfig

        raw_resolver_json = json.dumps(
            {
                "abort": False,
                "reason": "",
                "resolutions": [{"id": "hunk_0", "replacement": ""}],
                "extra_edits": [
                    {
                        "file": "src/test/fuzz/fuzz.cpp",
                        "old_text": (
                            "#ifdef FUZZ_MSAN\n"
                            "    // libFuzzer's main() is not MSan-instrumented, which causes false\n"
                            "    // positives. See https://github.com/google/oss-fuzz/pull/16707.\n"
                            "    // @param argc ![0]\n"
                            "    __msan_unpoison(argc, sizeof(*argc));\n"
                            "#endif\n"
                        ),
                        "new_text": "",
                        "rationale": "Remove unmerged MSAN block",
                    }
                ],
            }
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            repo.mkdir()
            work.mkdir()

            req = StageRequest(
                stage_name="Conflict Resolver",
                mode="resolve",
                system_prompt="sys",
                user_content="usr",
                repo_root=repo,
                work_dir=work,
                max_rounds=2,
                soft_timeout_s=30.0,
                hard_timeout_s=60.0,
            )

            agy = AgyCliBackend("agy_cli", BackendConfig(name="agy_cli", kind="agy_cli", model="m", cli_path="agy"))
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 0
            fake_proc.communicate.return_value = (
                json.dumps({"status": "success", "response": raw_resolver_json}),
                "",
            )
            fake_proc.poll.return_value = 0
            with (
                mock.patch("shutil.which", return_value="/usr/local/bin/agy"),
                mock.patch("subprocess.Popen", return_value=fake_proc),
            ):
                agy_res = agy.run_stage(req)
            self.assertTrue(agy_res.ok, agy_res.error)
            self.assertEqual(agy_res.body, raw_resolver_json)
            self.assertNotIn("`https://github.com/google/oss-fuzz/pull/16707`", agy_res.body)
            self.assertIn("https://github.com/google/oss-fuzz/pull/16707", agy_res.body)

            ds = DeepSeekApiBackend(
                "deepseek_api",
                BackendConfig(
                    name="deepseek_api",
                    kind="deepseek_api",
                    model="deepseek-v4-pro",
                    api_url="https://api.deepseek.com/chat/completions",
                    api_key_env="DEEPSEEK_API_KEY",
                ),
            )
            def _fake_ds_popen(cmd, **kwargs):  # noqa: ANN001
                out_idx = cmd.index("--output-json") + 1
                Path(cmd[out_idx]).write_text(
                    json.dumps(
                        {
                            "ok": True,
                            "model": "deepseek-v4-pro",
                            "body": raw_resolver_json,
                            "usage": {"prompt": 10, "completion": 10, "total": 20},
                            "rounds_used": 1,
                        }
                    ),
                    encoding="utf-8",
                )
                p = mock.MagicMock()
                p.returncode = 0
                p.communicate.return_value = ("", "")
                return p

            with (
                mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": "sk-test-key"}, clear=False),
                mock.patch("subprocess.Popen", side_effect=_fake_ds_popen),
            ):
                ds_res = ds.run_stage(req)
            self.assertTrue(ds_res.ok, ds_res.error)
            self.assertEqual(ds_res.body, raw_resolver_json)

        src_text = (
            "extern \"C\" int LLVMFuzzerInitialize(int* argc, char*** argv)\n"
            "{\n"
            "#ifdef FUZZ_MSAN\n"
            "    // positives. See https://github.com/google/oss-fuzz/pull/16707.\n"
            "    __msan_unpoison(argc, sizeof(*argc));\n"
            "#endif\n"
            "    SetArgs(*argc, *argv);\n"
            "}\n"
        )
        edited = apply_extra_edits(
            "src/test/fuzz/fuzz.cpp",
            src_text,
            [
                ExtraEdit(
                    "src/test/fuzz/fuzz.cpp",
                    "#ifdef FUZZ_MSAN\n  // positives. See https://github.com/google/oss-fuzz/pull/16707.\n  __msan_unpoison(argc, sizeof(*argc));\n#endif",
                    "",
                )
            ],
        )
        self.assertEqual(
            edited,
            "extern \"C\" int LLVMFuzzerInitialize(int* argc, char*** argv)\n"
            "{\n"
            "    SetArgs(*argc, *argv);\n"
            "}\n",
        )

    def test_compile_feedback_injected_and_escaped_in_cherry_pick_with_auto_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            work.mkdir()

            c_base = _init_repo(repo, {"src/a.cpp": "int f() {\n    return 0;\n}\n"})
            run_git(["checkout", "-b", "target", c_base], cwd=repo)
            c_target = _git_commit(repo, {"src/a.cpp": "int f() {\n    return 10;\n}\n"}, "target diverge")
            run_git(["checkout", "-b", "upstream", c_base], cwd=repo)
            c_up = _git_commit(repo, {"src/a.cpp": "int f() {\n    return 20;\n}\n"}, "upstream change")

            seen_contents: list[str] = []

            def _responder(req: StageRequest) -> StageResult:
                seen_contents.append(req.user_content)
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake",
                    body=json.dumps(
                        {
                            "abort": False,
                            "reason": "",
                            "resolutions": [
                                {"id": "hunk_0", "replacement": "    return 20;\n", "rationale": "Fixed compile"}
                            ],
                        }
                    ),
                    usage=TokenUsage(),
                    elapsed_s=0.1,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

            # 1. Empty compile_feedback omits <compile_error>
            res1 = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=_FakeResolverBackend(_responder),
                work_dir=work,
            )
            self.assertTrue(res1.ok, res1.error)
            self.assertNotIn("<compile_error>", seen_contents[0])

            # 2. Non-empty compile_feedback injects XML-escaped, bounded <compile_error>
            huge_feedback = ("error: undeclared </compile_error> identifier\n" + ("x" * 12_000))
            res2 = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_base,
                head_sha=c_up,
                target_base_sha=c_target,
                backend=_FakeResolverBackend(_responder),
                work_dir=work,
                compile_feedback=huge_feedback,
            )
            self.assertTrue(res2.ok, res2.error)
            self.assertIn("<compile_error>", seen_contents[1])
            self.assertIn("&lt;/compile_error>", seen_contents[1])
            self.assertIn("... [truncated]", seen_contents[1])
            inner_start = seen_contents[1].index("<compile_error>\n") + len("<compile_error>\n")
            inner_end = seen_contents[1].index("\n</compile_error>")
            self.assertLessEqual(len(seen_contents[1][inner_start:inner_end].encode("utf-8")), 8_500)

    def test_git_subtree_merge_replay_direct_sync_and_conflict_resolver(self) -> None:
        from bitcoin_review_bot.conflict_resolver import is_subtree_merge_range, select_replay_commits
        from bitcoin_review_bot.direct_sync import _has_unretried_subtree_conflict, _prepare_mirror_commit

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            work.mkdir()

            c_base = _init_repo(
                repo,
                {
                    "CMakeLists.txt": "project(BitcoinCore)\n",
                    ".github/workflows/ci.yml": "name: BitcoinCI\n",
                    "src/ipc/libmultiprocess/CMakeLists.txt": "project(LibMP 1.0)\n",
                    "src/ipc/libmultiprocess/proxy.cpp": "int mp_ver() {\n    return 1;\n}\n",
                },
            )

            # Diverged fork target branch (clean vs subtree, plus a second target with a genuine conflict inside subtree)
            run_git(["checkout", "-b", "target_clean", c_base], cwd=repo)
            c_target_clean = _git_commit(repo, {"src/fork_feature.cpp": "int fork_only = 1;\n"}, "fork feature")

            run_git(["checkout", "-b", "target_conflict", c_target_clean], cwd=repo)
            c_target_conflict = _git_commit(
                repo,
                {"src/ipc/libmultiprocess/proxy.cpp": b"int mp_ver() {\n    return 99;\n}\n"},
                "fork tweak inside subtree",
            )

            # Orphan subtree squash commit (paths relative to subtree root, colliding with Bitcoin root filenames)
            run_git(["checkout", "--orphan", "subtree_squash"], cwd=repo)
            run_git(["rm", "-rf", "."], cwd=repo)
            c_squash = _git_commit(
                repo,
                {
                    "CMakeLists.txt": "project(LibMP 2.0)\n",
                    ".github/workflows/ci.yml": "name: LibMPCI\n",
                    "proxy.cpp": "int mp_ver() {\n    return 2;\n}\n",
                },
                "Squashed 'src/ipc/libmultiprocess/' changes from aaa..bbb\n\n"
                "git-subtree-dir: src/ipc/libmultiprocess\n"
                "git-subtree-split: 1111111111111111111111111111111111111111\n",
            )

            # Upstream merge commit shifting the subtree files under src/ipc/libmultiprocess/
            run_git(["checkout", "-b", "upstream_main", c_base], cwd=repo)
            run_git(["merge", "--allow-unrelated-histories", "-s", "ours", "--no-commit", c_squash], cwd=repo)
            (repo / "src/ipc/libmultiprocess/CMakeLists.txt").write_text(
                "project(LibMP 2.0)\n", encoding="utf-8", newline="\n"
            )
            (repo / "src/ipc/libmultiprocess/proxy.cpp").write_text(
                "int mp_ver() {\n    return 2;\n}\n", encoding="utf-8", newline="\n"
            )
            run_git(
                ["add", "src/ipc/libmultiprocess/CMakeLists.txt", "src/ipc/libmultiprocess/proxy.cpp"],
                cwd=repo,
            )
            run_git(
                [
                    "-c",
                    "user.name=Maintainer",
                    "-c",
                    "user.email=m@example.com",
                    "commit",
                    "-m",
                    "Merge bitcoin/bitcoin#37168: Update libmultiprocess subtree",
                ],
                cwd=repo,
            )
            c_subtree_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            # 1. Subtree detection & replay selection
            self.assertTrue(is_subtree_merge_range(repo, c_base, c_subtree_merge))
            self.assertEqual(select_replay_commits(repo, c_base, c_subtree_merge), [c_subtree_merge])
            self.assertFalse(is_subtree_merge_range(repo, c_base, c_target_clean))

            # 2. _prepare_mirror_commit applies cleanly onto diverged fork without touching root CMakeLists/ci.yml
            status, new_sha, _tree, _msg = _prepare_mirror_commit(
                repo,
                base_sha=c_base,
                head_sha=c_subtree_merge,
                target_base_sha=c_target_clean,
            )
            self.assertEqual(status, "cherry_picked")
            self.assertTrue(new_sha)
            self.assertEqual(
                run_git(["show", f"{new_sha}:CMakeLists.txt"], cwd=repo).stdout,
                "project(BitcoinCore)\n",
            )
            self.assertEqual(
                run_git(["show", f"{new_sha}:.github/workflows/ci.yml"], cwd=repo).stdout,
                "name: BitcoinCI\n",
            )
            self.assertEqual(
                run_git(["show", f"{new_sha}:src/ipc/libmultiprocess/CMakeLists.txt"], cwd=repo).stdout,
                "project(LibMP 2.0)\n",
            )
            self.assertEqual(
                run_git(["show", f"{new_sha}:src/ipc/libmultiprocess/proxy.cpp"], cwd=repo).stdout,
                "int mp_ver() {\n    return 2;\n}\n",
            )

            # 3. Genuine conflict inside subtree feeds first-parent patch (-m --first-parent) to resolver
            seen_prompts: list[str] = []

            def _resolve_subtree(req: StageRequest) -> StageResult:
                seen_prompts.append(req.user_content)
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake",
                    body=json.dumps(
                        {
                            "abort": False,
                            "reason": "",
                            "resolutions": [
                                {"id": "hunk_0", "replacement": "    return 2;\n", "rationale": "Take subtree 2.0"}
                            ],
                        }
                    ),
                    usage=TokenUsage(),
                    elapsed_s=0.1,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

            res = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_base,
                head_sha=c_subtree_merge,
                target_base_sha=c_target_conflict,
                backend=_FakeResolverBackend(_resolve_subtree),
                work_dir=work,
            )
            self.assertTrue(res.ok, res.error)
            self.assertEqual(res.conflict_files, ("src/ipc/libmultiprocess/proxy.cpp",))
            self.assertEqual(len(seen_prompts), 1)
            self.assertIn("+    return 2;", seen_prompts[0])
            self.assertEqual(
                run_git(["show", f"{res.resolved_head_sha}:CMakeLists.txt"], cwd=repo).stdout,
                "project(BitcoinCore)\n",
            )

            # 4. Pending-conflict retry detector flags legacy unretried subtree entries once
            self.assertTrue(
                _has_unretried_subtree_conflict(
                    repo,
                    {c_subtree_merge: {"upstream_base_sha": c_base}},
                )
            )
            self.assertFalse(
                _has_unretried_subtree_conflict(
                    repo,
                    {c_subtree_merge: {"upstream_base_sha": c_base, "subtree_checked": True}},
                )
            )

    def test_git_subtree_merge_preserves_two_parent_squash_chained_hybrid_and_conflict(self) -> None:
        from bitcoin_review_bot.conflict_resolver import (
            select_replay_commits,
            verify_subtree_pure,
        )
        from bitcoin_review_bot.direct_sync import (
            _format_conflict_pr_body_note,
            _format_subtree_pr_body_note,
            _prepare_mirror_commit,
            _sanitize_commit_message_refs,
            _strip_auto_resolved_draft_banner,
        )

        def _assert_commit_msg_lint_ok(repo_dir: Path, rev_range: str) -> None:
            shas = [
                ln.strip()
                for ln in run_git(["log", rev_range, "--format=%H"], cwd=repo_dir).stdout.splitlines()
                if ln.strip()
            ]
            self.assertTrue(shas, f"Expected commits in {rev_range}")
            for sha in shas:
                body = run_git(["log", "-1", "--format=%B", sha], cwd=repo_dir).stdout
                lines = body.splitlines()
                if len(lines) >= 2:
                    self.assertEqual(
                        lines[1],
                        "",
                        f"Commit {sha} subject line must be followed by blank line (got {lines[1]!r})",
                    )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            work = root / "work"
            work.mkdir()

            # 0. Base repo with an initial pure git-subtree merge for src/ipc/libmultiprocess (S0)
            c_root = _init_repo(
                repo,
                {
                    "CMakeLists.txt": "project(BitcoinCore)\n",
                    "src/init.cpp": "int init_ipc() { return 1; }\n",
                },
            )
            run_git(["checkout", "--orphan", "subtree_s0"], cwd=repo)
            run_git(["rm", "-rf", "."], cwd=repo)
            s0 = _git_commit(
                repo,
                {
                    "CMakeLists.txt": b"project(LibMP 1.0)\n",
                    "proxy.cpp": b"int mp_ver() {\n    return 1;\n}\n",
                },
                "Squashed 'src/ipc/libmultiprocess/' changes from 000..aaa\n\n"
                "git-subtree-dir: src/ipc/libmultiprocess\n"
                "git-subtree-split: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            )
            run_git(["checkout", "-b", "shared_base", c_root], cwd=repo)
            run_git(["merge", "--allow-unrelated-histories", "-s", "ours", "--no-commit", s0], cwd=repo)
            (repo / "src/ipc/libmultiprocess").mkdir(parents=True, exist_ok=True)
            (repo / "src/ipc/libmultiprocess/CMakeLists.txt").write_text(
                "project(LibMP 1.0)\n", encoding="utf-8", newline="\n"
            )
            (repo / "src/ipc/libmultiprocess/proxy.cpp").write_text(
                "int mp_ver() {\n    return 1;\n}\n", encoding="utf-8", newline="\n"
            )
            run_git(["add", "src/ipc/libmultiprocess"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Maintainer",
                    "-c",
                    "user.email=m@example.com",
                    "commit",
                    "-m",
                    "Merge initial libmultiprocess subtree",
                ],
                cwd=repo,
            )
            c_shared = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            ok0, msg0 = verify_subtree_pure(repo, "src/ipc/libmultiprocess", c_shared)
            self.assertTrue(ok0, msg0)

            # Diverged target fork branch (plus a target branch with a conflict inside the subtree)
            run_git(["checkout", "-b", "target_master", c_shared], cwd=repo)
            c_target = _git_commit(repo, {"src/fork_only.cpp": "int fork_only = 1;\n"}, "fork feature")

            run_git(["checkout", "-b", "target_conflict", c_target], cwd=repo)
            c_target_conflict = _git_commit(
                repo,
                {"src/ipc/libmultiprocess/proxy.cpp": b"int mp_ver() {\n    return 99;\n}\n"},
                "fork tweak inside subtree",
            )

            # Advance upstream master independently (so PR tip is based on older c_shared)
            run_git(["checkout", "-b", "upstream_master", c_shared], cwd=repo)
            c_up_base = _git_commit(repo, {"src/up_only.cpp": "int up_only = 1;\n"}, "upstream unrelated")

            # 1. Upstream PR #1 (Shape 1: standard Bitcoin Core subtree update PR with refs to sanitize)
            run_git(["checkout", "-b", "squash_s1", s0], cwd=repo)
            s1 = _git_commit(
                repo,
                {
                    "CMakeLists.txt": b"project(LibMP 2.0)\n",
                    "proxy.cpp": b"int mp_ver() {\n    return 2;\n}\n",
                },
                "Squashed 'src/ipc/libmultiprocess/' changes from aaa..bbb\n\n"
                "bbb1234 Merge bitcoin-core/libmultiprocess#405: fix disconnect race (after bitcoin/bitcoin#36747)\n\n"
                "git-subtree-dir: src/ipc/libmultiprocess\n"
                "git-subtree-split: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
            )
            run_git(["checkout", "-b", "pr1_tip", c_shared], cwd=repo)
            run_git(["merge", "-s", "ours", "--no-commit", s1], cwd=repo)
            (repo / "src/ipc/libmultiprocess/CMakeLists.txt").write_text(
                "project(LibMP 2.0)\n", encoding="utf-8", newline="\n"
            )
            (repo / "src/ipc/libmultiprocess/proxy.cpp").write_text(
                "int mp_ver() {\n    return 2;\n}\n", encoding="utf-8", newline="\n"
            )
            run_git(["add", "src/ipc/libmultiprocess"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Author",
                    "-c",
                    "user.email=author@example.com",
                    "commit",
                    "-m",
                    f"Merge commit '{s1}' into pr/subtree-16",
                ],
                cwd=repo,
            )
            c_pr1_tip = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            run_git(["checkout", "upstream_master"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Maintainer",
                    "-c",
                    "user.email=m@example.com",
                    "merge",
                    "--no-ff",
                    c_pr1_tip,
                    "-m",
                    "Merge bitcoin/bitcoin#37168: Update libmultiprocess subtree",
                ],
                cwd=repo,
            )
            c_up_pr1_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            self.assertEqual(select_replay_commits(repo, c_up_base, c_up_pr1_merge), [c_pr1_tip])

            status1, new_pr1_sha, _tree1, _err1 = _prepare_mirror_commit(
                repo,
                base_sha=c_up_base,
                head_sha=c_up_pr1_merge,
                target_base_sha=c_target,
            )
            self.assertEqual(status1, "cherry_picked")
            self.assertFalse((repo / ".git" / "CHERRY_PICK_HEAD").exists())

            pr1_parents = (
                run_git(["rev-list", "--parents", "-n", "1", new_pr1_sha], cwd=repo).stdout.strip().split()[1:]
            )
            self.assertEqual(len(pr1_parents), 2)
            self.assertEqual(pr1_parents[0], c_target)
            recreated_s1 = pr1_parents[1]
            self.assertNotEqual(recreated_s1, s1)  # recreated with sanitized refs
            recreated_s1_parents = (
                run_git(["rev-list", "--parents", "-n", "1", recreated_s1], cwd=repo).stdout.strip().split()[1:]
            )
            self.assertEqual(recreated_s1_parents, [s0])
            recreated_s1_msg = run_git(["log", "-1", "--format=%B", recreated_s1], cwd=repo).stdout
            self.assertNotIn("bitcoin-core/libmultiprocess#405", recreated_s1_msg)
            self.assertNotIn("bitcoin/bitcoin#36747", recreated_s1_msg)
            self.assertIn("git-subtree-dir: src/ipc/libmultiprocess", recreated_s1_msg)
            self.assertIn("git-subtree-split: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", recreated_s1_msg)
            self.assertEqual(
                run_git(["rev-parse", f"{recreated_s1}^{{tree}}"], cwd=repo).stdout.strip(),
                run_git(["rev-parse", f"{s1}^{{tree}}"], cwd=repo).stdout.strip(),
            )
            ok1, msg1 = verify_subtree_pure(repo, "src/ipc/libmultiprocess", new_pr1_sha)
            self.assertTrue(ok1, msg1)
            _assert_commit_msg_lint_ok(repo, f"{c_target}..{new_pr1_sha}")

            # 2. Chained follow-up subtree PR #2 after PR #1 merged via merge commit into target_master
            run_git(["checkout", "target_master"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Maintainer",
                    "-c",
                    "user.email=m@example.com",
                    "merge",
                    "--no-ff",
                    new_pr1_sha,
                    "-m",
                    "Merge PR #84 (subtree update)",
                ],
                cwd=repo,
            )
            c_target_after_pr1 = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            ok_merged, msg_merged = verify_subtree_pure(repo, "src/ipc/libmultiprocess", c_target_after_pr1)
            self.assertTrue(ok_merged, msg_merged)

            # Upstream PR #2 is a hybrid PR: prep commit + subtree merge (S2 parented on original s1) + caller commit
            run_git(["checkout", "-b", "squash_s2", s1], cwd=repo)
            s2 = _git_commit(
                repo,
                {
                    "CMakeLists.txt": b"project(LibMP 3.0)\n",
                    "proxy.cpp": b"int mp_ver() {\n    return 3;\n}\n",
                },
                "Squashed 'src/ipc/libmultiprocess/' changes from bbb..ccc\n\n"
                "ccc9999 Merge bitcoin-core/libmultiprocess#499: bump to 3.0\n\n"
                "git-subtree-dir: src/ipc/libmultiprocess\n"
                "git-subtree-split: cccccccccccccccccccccccccccccccccccccccc\n",
            )
            run_git(["checkout", "-b", "pr2_tip", c_up_pr1_merge], cwd=repo)
            c_pr2_prep = _git_commit(repo, {"src/init.cpp": "int init_ipc() { return 2; }\n"}, "ipc: prep for 3.0")
            run_git(["merge", "-s", "ours", "--no-commit", s2], cwd=repo)
            (repo / "src/ipc/libmultiprocess/CMakeLists.txt").write_text(
                "project(LibMP 3.0)\n", encoding="utf-8", newline="\n"
            )
            (repo / "src/ipc/libmultiprocess/proxy.cpp").write_text(
                "int mp_ver() {\n    return 3;\n}\n", encoding="utf-8", newline="\n"
            )
            run_git(["add", "src/ipc/libmultiprocess"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Author",
                    "-c",
                    "user.email=author@example.com",
                    "commit",
                    "-m",
                    f"Merge commit '{s2}' into pr/subtree-17",
                ],
                cwd=repo,
            )
            c_pr2_sub = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            c_pr2_caller = _git_commit(
                repo,
                {"src/init.cpp": "int init_ipc() { return 3; }\n"},
                "ipc: use libmultiprocess 3.0 API",
            )

            run_git(["checkout", "upstream_master"], cwd=repo)
            run_git(
                [
                    "-c",
                    "user.name=Maintainer",
                    "-c",
                    "user.email=m@example.com",
                    "merge",
                    "--no-ff",
                    c_pr2_caller,
                    "-m",
                    "Merge bitcoin/bitcoin#38000: Update libmultiprocess to 3.0",
                ],
                cwd=repo,
            )
            c_up_pr2_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            self.assertEqual(
                select_replay_commits(repo, c_up_pr1_merge, c_up_pr2_merge),
                [c_pr2_prep, c_pr2_sub, c_pr2_caller],
            )
            status2, new_pr2_sha, _tree2, _err2 = _prepare_mirror_commit(
                repo,
                base_sha=c_up_pr1_merge,
                head_sha=c_up_pr2_merge,
                target_base_sha=c_target_after_pr1,
            )
            self.assertEqual(status2, "cherry_picked")
            ok2, msg2 = verify_subtree_pure(repo, "src/ipc/libmultiprocess", new_pr2_sha)
            self.assertTrue(ok2, msg2)
            self.assertEqual(
                run_git(["show", f"{new_pr2_sha}:src/init.cpp"], cwd=repo).stdout,
                "int init_ipc() { return 3; }\n",
            )
            # Verify recreated S2 chained onto target's recreated_s1 and did NOT pull in unsanitized upstream s1
            pr2_all_commits = [
                ln.strip()
                for ln in run_git(
                    ["rev-list", f"{c_target_after_pr1}..{new_pr2_sha}"], cwd=repo
                ).stdout.splitlines()
                if ln.strip()
            ]
            self.assertEqual(len(pr2_all_commits), 4)  # prep, subtree_merge, recreated_s2, caller
            self.assertNotIn(s1, pr2_all_commits)
            _assert_commit_msg_lint_ok(repo, f"{c_target_after_pr1}..{new_pr2_sha}")

            # 3. Auto-resolved conflict on subtree PR #1 still emits a pure 2-parent subtree merge commit
            def _resolve_subtree_take_upstream(req: StageRequest) -> StageResult:
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake",
                    body=json.dumps(
                        {
                            "abort": False,
                            "reason": "",
                            "resolutions": [
                                {"id": "hunk_0", "replacement": "    return 2;\n", "rationale": "Take subtree 2.0"}
                            ],
                        }
                    ),
                    usage=TokenUsage(),
                    elapsed_s=0.1,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

            res = cherry_pick_with_auto_resolve(
                repo,
                base_sha=c_up_base,
                head_sha=c_up_pr1_merge,
                target_base_sha=c_target_conflict,
                backend=_FakeResolverBackend(_resolve_subtree_take_upstream),
                work_dir=work,
                sanitize_msg_fn=_sanitize_commit_message_refs,
            )
            self.assertTrue(res.ok, res.error)
            res_parents = (
                run_git(["rev-list", "--parents", "-n", "1", res.resolved_head_sha], cwd=repo)
                .stdout.strip()
                .split()[1:]
            )
            self.assertEqual(len(res_parents), 2)
            self.assertEqual(res_parents[0], c_target_conflict)
            ok_res, msg_res = verify_subtree_pure(repo, "src/ipc/libmultiprocess", res.resolved_head_sha)
            self.assertTrue(ok_res, msg_res)
            _assert_commit_msg_lint_ok(repo, f"{c_target_conflict}..{res.resolved_head_sha}")

            # 4. Subtree PR body warning survives stripping the auto-resolved Draft PR banner
            subtree_note = _format_subtree_pr_body_note()
            self.assertIn("Create a merge commit", subtree_note)
            conflict_note = _format_conflict_pr_body_note(
                res,
                target_repo="bitcoin-v/bitcoin",
                target_base="master",
                target_base_sha=c_target_conflict,
            )
            combined_body = (
                f"{conflict_note}\n\n{subtree_note}\n\n"
                f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up_pr1_merge}"
            )
            stripped = _strip_auto_resolved_draft_banner(combined_body)
            self.assertNotIn("Draft PR (auto-resolved merge conflict)", stripped)
            self.assertIn(subtree_note, stripped)
            self.assertIn(f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up_pr1_merge}", stripped)


if __name__ == "__main__":
    unittest.main()
