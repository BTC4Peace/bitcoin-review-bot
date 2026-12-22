"""Unit tests for scripts/ci_diff_mutate.py."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import ci_diff_mutate as dm  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


class CiDiffMutateTests(unittest.TestCase):
    def test_module_test_map_covers_all_production_modules(self) -> None:
        discovered_prod: set[str] = set()
        for root_rel in dm.ELIGIBLE_ROOTS:
            root_dir = _REPO_ROOT / root_rel
            self.assertTrue(root_dir.is_dir(), f"Missing production root {root_dir}")
            for py_file in root_dir.rglob("*.py"):
                rel = py_file.relative_to(_REPO_ROOT).as_posix()
                if dm.is_eligible_module(rel):
                    discovered_prod.add(rel)

        self.assertEqual(len(discovered_prod), 62)
        self.assertEqual(set(dm.MODULE_TEST_MAP.keys()), discovered_prod)

        for mod_rel, test_list in dm.MODULE_TEST_MAP.items():
            self.assertGreater(len(test_list), 0, f"No tests mapped for {mod_rel}")
            for test_rel in test_list:
                self.assertTrue(
                    (_REPO_ROOT / test_rel).is_file(),
                    f"Missing mapped test file {test_rel} for {mod_rel}",
                )

    def test_basename_fallback_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src" / "bitcoin_review_bot").mkdir(parents=True)
            (root / "tests" / "unit").mkdir(parents=True)
            (root / "companion" / "bitcoin_audit_worker").mkdir(parents=True)
            (root / "companion" / "tests").mkdir(parents=True)
            (root / "fuzzer" / "bitcoin_fuzz_lab").mkdir(parents=True)
            (root / "fuzzer" / "tests").mkdir(parents=True)

            (root / "tests" / "unit" / "test_new_mod.py").write_text("", encoding="utf-8")
            (root / "companion" / "tests" / "test_comp_mod.py").write_text("", encoding="utf-8")
            (root / "fuzzer" / "tests" / "test_fuzz_mod.py").write_text("", encoding="utf-8")

            self.assertEqual(
                dm.resolve_target_tests("src/bitcoin_review_bot/new_mod.py", root),
                ["tests/unit/test_new_mod.py"],
            )
            self.assertEqual(
                dm.resolve_target_tests("companion/bitcoin_audit_worker/comp_mod.py", root),
                ["companion/tests/test_comp_mod.py"],
            )
            self.assertEqual(
                dm.resolve_target_tests("fuzzer/bitcoin_fuzz_lab/fuzz_mod.py", root),
                ["fuzzer/tests/test_fuzz_mod.py"],
            )
            self.assertEqual(
                dm.resolve_target_tests("src/bitcoin_review_bot/untested_mod.py", root),
                [],
            )

    def test_parse_unified_diff_lines(self) -> None:
        diff = textwrap.dedent(
            """\
            diff --git a/src/bitcoin_review_bot/prompt.py b/src/bitcoin_review_bot/prompt.py
            index 1111111..2222222 100644
            --- a/src/bitcoin_review_bot/prompt.py
            +++ b/src/bitcoin_review_bot/prompt.py
            @@ -10,0 +11,3 @@ def foo():
            +    a = 1
            +    b = 2
            +    c = 3
            @@ -25 +28 @@ def bar():
            +    return True
            @@ -40,2 +43,0 @@ def baz():
            diff --git a/src/bitcoin_review_bot/__init__.py b/src/bitcoin_review_bot/__init__.py
            --- a/src/bitcoin_review_bot/__init__.py
            +++ b/src/bitcoin_review_bot/__init__.py
            @@ -1 +1 @@
            +__version__ = "1"
            diff --git a/tests/unit/test_prompt.py b/tests/unit/test_prompt.py
            --- a/tests/unit/test_prompt.py
            +++ b/tests/unit/test_prompt.py
            @@ -5 +5 @@
            +pass
            """
        )
        parsed = dm.parse_unified_diff_lines(diff)
        self.assertEqual(parsed, {"src/bitcoin_review_bot/prompt.py": {11, 12, 13, 28}})

    def test_ast_operators_and_suppression(self) -> None:
        source = textwrap.dedent(
            '''\
            """Module docstring should not mutate 1 == 1."""

            from typing import TYPE_CHECKING

            if TYPE_CHECKING:
                x = 1 == 2

            SENTINEL_FLAG = True
            ANNOTATED: bool = True

            def sample(flag: bool = True, *, opt: bool = False) -> bool:
                """Function docstring True == False."""
                logger.info("x=%s", 1 == 2)
                logging.warning("flag=%s", True)
                print(1 + 2, not flag)
                if flag:
                    a = 10 + 5
                    b = 10 * 2
                if a == 15:
                    return a < 20 and b >= 20
                if not opt:
                    return "hello" + "world"
                s = "abc" * 3
                b_cat = b"x" + b"y"
                f_cat = f"{a}" + "z"
                pair_sum = a + b
                bool_sum = True + 1
                helper(strict=True)
                return False

            if __name__ == "__main__":
                sample(False)
            '''
        )
        mutants = dm.discover_mutants(source, "src/bitcoin_review_bot/sample.py")
        ops_and_before = [(m.operator, m.before, m.after) for m in mutants]

        # Expected mutations
        self.assertIn(("bool_const", "True", "False"), ops_and_before)  # ANNOTATED = True
        self.assertIn(("bool_const", "False", "True"), ops_and_before)  # return False
        self.assertIn(("if_guard", "if flag:", "if not flag:"), ops_and_before)
        self.assertIn(("arith", "10 + 5", "10 - 5"), ops_and_before)
        self.assertIn(("arith", "10 * 2", "10 // 2"), ops_and_before)
        self.assertIn(("compare", "a == 15", "a != 15"), ops_and_before)
        self.assertIn(("compare", "a < 20", "a <= 20"), ops_and_before)
        self.assertIn(("compare", "b >= 20", "b > 20"), ops_and_before)
        self.assertIn(("boolop", "a < 20 and b >= 20", "a < 20 or b >= 20"), ops_and_before)
        self.assertIn(("not", "not opt", "opt"), ops_and_before)

        # Suppressed mutations must NOT appear
        for _op, before, _after in ops_and_before:
            self.assertNotIn("1 == 2", before)
            self.assertNotIn("hello", before)
            self.assertNotIn("abc", before)
            self.assertNotIn('b"x"', before)
            self.assertNotIn("f'", before)
            self.assertNotIn("a + b", before)
            self.assertNotIn("True + 1", before)
            # `if a == 15:` and `if not opt:` must NOT also emit if_guard
            self.assertNotEqual(before, "if a == 15:")
            self.assertNotEqual(before, "if not opt:")

        # Count bool_const flips: ANNOTATED = True (line 9), True + 1 (line 27), return False (line 29);
        # SENTINEL_FLAG, function defaults, and keyword arg strict=True must be skipped.
        bool_const_lines = sorted(m.line for m in mutants if m.operator == "bool_const")
        self.assertEqual(bool_const_lines, [9, 27, 29])

        # Verify every discovered mutant produces valid, parseable Python
        for m in mutants:
            mutated_src = dm.apply_mutant(source, m)
            compile(mutated_src, "<mutant>", "exec")

    def test_round_robin_budget_distribution(self) -> None:
        m_a = [
            dm.MutantSpec("src/bitcoin_review_bot/a.py", ln, 0, "compare", "x == 1", "x != 1", ln)
            for ln in range(1, 6)
        ]
        m_b = [
            dm.MutantSpec("src/bitcoin_review_bot/b.py", ln, 0, "compare", "y == 1", "y != 1", ln)
            for ln in range(1, 6)
        ]
        m_c = [
            dm.MutantSpec("src/bitcoin_review_bot/c.py", 1, 0, "compare", "z == 1", "z != 1", 1),
        ]
        selected = dm.select_mutants_round_robin(m_a + m_b + m_c, max_mutants=5)
        self.assertEqual(
            [(s.rel_path, s.line) for s in selected],
            [
                ("src/bitcoin_review_bot/a.py", 1),
                ("src/bitcoin_review_bot/b.py", 1),
                ("src/bitcoin_review_bot/c.py", 1),
                ("src/bitcoin_review_bot/a.py", 2),
                ("src/bitcoin_review_bot/b.py", 2),
            ],
        )

    def test_pythonpath_shadows_editable_install_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shadow_src = Path(tmp) / "src"
            pkg = shadow_src / "bitcoin_review_bot"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("SHADOW_MARKER = 'from_shadow_tree'\n", encoding="utf-8")
            env = dm._build_pythonpath_env(shadow_src)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import bitcoin_review_bot, sys; "
                    "print(getattr(bitcoin_review_bot, 'SHADOW_MARKER', 'missing')); "
                    "print(sys.path[1])",
                ],
                cwd=str(_REPO_ROOT),
                env=env,
                capture_output=True,
                encoding="utf-8",
                check=True,
            )
            lines = proc.stdout.strip().splitlines()
            self.assertEqual(lines[0], "from_shadow_tree")
            self.assertEqual(Path(lines[1]).resolve(), shadow_src.resolve())

    def test_shadow_tree_killed_survived_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src" / "bitcoin_review_bot").mkdir(parents=True)
            (repo / "tests" / "unit").mkdir(parents=True)
            (repo / "src" / "bitcoin_review_bot" / "__init__.py").write_text("", encoding="utf-8")
            mod_file = repo / "src" / "bitcoin_review_bot" / "calc.py"
            orig_code = textwrap.dedent(
                """\
                import time

                def check_positive(n: int) -> bool:
                    return n > 0

                def untested_helper(n: int) -> int:
                    return n + 1

                def slow_if_flipped(flag: bool) -> int:
                    if flag:
                        return 1
                    time.sleep(2.0)
                    return 0
                """
            )
            mod_file.write_text(orig_code, encoding="utf-8")

            test_file = repo / "tests" / "unit" / "test_calc.py"
            test_file.write_text(
                textwrap.dedent(
                    """\
                    import unittest
                    from bitcoin_review_bot.calc import check_positive, slow_if_flipped

                    class CalcTests(unittest.TestCase):
                        def test_positive(self) -> None:
                            self.assertTrue(check_positive(1))
                            self.assertFalse(check_positive(0))

                        def test_slow(self) -> None:
                            self.assertEqual(slow_if_flipped(True), 1)
                    """
                ),
                encoding="utf-8",
            )

            summary_path = Path(tmp) / "summary.md"
            json_path = Path(tmp) / "results.json"

            rc = dm.main(
                [
                    "--repo-root",
                    str(repo),
                    "--full",
                    "src/bitcoin_review_bot/calc.py",
                    "--max-mutants",
                    "10",
                    "--workers",
                    "2",
                    "--timeout",
                    "0.8",
                    "--summary-file",
                    str(summary_path),
                    "--json-out",
                    str(json_path),
                ]
            )
            self.assertEqual(rc, 0)
            # Original source untouched
            self.assertEqual(mod_file.read_text(encoding="utf-8"), orig_code)

            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(report["baseline_ok"])
            statuses = {(r["line"], r["operator"]): r["status"] for r in report["results"]}
            self.assertEqual(statuses[(4, "compare")], "KILLED")
            self.assertEqual(statuses[(7, "arith")], "SURVIVED")
            self.assertEqual(statuses[(10, "if_guard")], "TIMEOUT")

            md = summary_path.read_text(encoding="utf-8")
            self.assertIn("SURVIVED", md)
            self.assertIn("KILLED", md)
            self.assertIn("TIMEOUT", md)

    def test_baseline_failure_and_empty_diff_exit_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src" / "bitcoin_review_bot").mkdir(parents=True)
            (repo / "tests" / "unit").mkdir(parents=True)
            (repo / "src" / "bitcoin_review_bot" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "src" / "bitcoin_review_bot" / "broken.py").write_text(
                "def f(x):\n    return x == 1\n",
                encoding="utf-8",
            )
            (repo / "tests" / "unit" / "test_broken.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.fail('boom')\n",
                encoding="utf-8",
            )
            summary_path = Path(tmp) / "summary.md"
            json_path = Path(tmp) / "out.json"
            rc = dm.main(
                [
                    "--repo-root",
                    str(repo),
                    "--full",
                    "src/bitcoin_review_bot/broken.py",
                    "--summary-file",
                    str(summary_path),
                    "--json-out",
                    str(json_path),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertFalse(data["baseline_ok"])
            self.assertIn("Baseline tests did not pass", summary_path.read_text(encoding="utf-8"))

            # Empty diff in a real git repo exits 0 cleanly
            git_repo = Path(tmp) / "git_repo"
            git_repo.mkdir()
            _git(git_repo, "init")
            _git(git_repo, "config", "user.email", "ci@example.invalid")
            _git(git_repo, "config", "user.name", "CI")
            (git_repo / "README.md").write_text("hi\n", encoding="utf-8")
            _git(git_repo, "add", "README.md")
            _git(git_repo, "commit", "-m", "init")
            base_sha = _git(git_repo, "rev-parse", "HEAD")
            (git_repo / "README.md").write_text("hi2\n", encoding="utf-8")
            _git(git_repo, "add", "README.md")
            _git(git_repo, "commit", "-m", "docs")

            diff_summary = Path(tmp) / "diff_summary.md"
            rc2 = dm.main(
                [
                    "--repo-root",
                    str(git_repo),
                    "--base",
                    base_sha,
                    "--head",
                    "HEAD",
                    "--summary-file",
                    str(diff_summary),
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertIn("No eligible production `.py` lines changed", diff_summary.read_text(encoding="utf-8"))

    def test_invalid_cli_args_exit_2(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            dm.main([])
        self.assertEqual(ctx.exception.code, 2)

        with self.assertRaises(SystemExit) as ctx2:
            dm.main(["--full", "nonexistent/module.py"])
        self.assertEqual(ctx2.exception.code, 2)

    def test_select_mutants_even_spans_full_module(self) -> None:
        mutants = [
            dm.MutantSpec(
                rel_path="src/bitcoin_review_bot/prompt.py",
                line=i + 1,
                col=0,
                operator="compare",
                before="a == b",
                after="a != b",
                node_id=i,
            )
            for i in range(200)
        ]
        picked = dm.select_mutants_even(mutants, 5)
        self.assertEqual([m.line for m in picked], [1, 50, 100, 150, 200])
        self.assertEqual([m.line for m in dm.select_mutants_even(mutants, 1)], [1])
        self.assertEqual(len(dm.select_mutants_even(mutants, 500)), 200)
        self.assertEqual(dm.select_mutants_even(mutants, 0), [])

    def test_negative_memory_limit_rejected_and_posix_oom_mutant_killed(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            dm.main(["--full", "src/bitcoin_review_bot/prompt.py", "--memory-limit-mb", "-1"])
        self.assertEqual(ctx.exception.code, 2)

        if os.name != "posix":
            return

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src" / "bitcoin_review_bot").mkdir(parents=True)
            (repo / "tests" / "unit").mkdir(parents=True)
            (repo / "src" / "bitcoin_review_bot" / "__init__.py").write_text("", encoding="utf-8")
            (repo / "src" / "bitcoin_review_bot" / "alloc_loop.py").write_text(
                textwrap.dedent(
                    """\
                    def scan(n: int) -> int:
                        out = []
                        i = 0
                        while i < n:
                            out.append(i)
                            i = i + 1
                        return len(out)
                    """
                ),
                encoding="utf-8",
            )
            (repo / "tests" / "unit" / "test_alloc_loop.py").write_text(
                textwrap.dedent(
                    """\
                    import unittest
                    from bitcoin_review_bot.alloc_loop import scan

                    class AllocTests(unittest.TestCase):
                        def test_scan(self) -> None:
                            self.assertEqual(scan(5), 5)
                    """
                ),
                encoding="utf-8",
            )
            json_path = Path(tmp) / "out.json"
            rc = dm.main(
                [
                    "--repo-root",
                    str(repo),
                    "--full",
                    "src/bitcoin_review_bot/alloc_loop.py",
                    "--max-mutants",
                    "10",
                    "--workers",
                    "2",
                    "--timeout",
                    "15",
                    "--memory-limit-mb",
                    "256",
                    "--json-out",
                    str(json_path),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(data["baseline_ok"])
            arith_res = [r for r in data["results"] if r["operator"] == "arith"]
            self.assertEqual(len(arith_res), 1)
            self.assertEqual(arith_res[0]["status"], "KILLED")


if __name__ == "__main__":
    unittest.main()
