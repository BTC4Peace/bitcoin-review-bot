"""Unit tests for scripts/ci_coverage_summary.py."""

from __future__ import annotations

import json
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

import ci_coverage_summary as cs  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


class CiCoverageSummaryTests(unittest.TestCase):
    def test_parse_coverage_json_and_path_normalization(self) -> None:
        fake_root = Path("/workspace/bitcoin-review-bot")
        payload = {
            "files": {
                "/workspace/bitcoin-review-bot/src/bitcoin_review_bot/prompt.py": {
                    "executed_lines": [1, 2, 3, 5],
                    "missing_lines": [6],
                    "executed_branches": [[5, 7], [5, -1]],
                    "missing_branches": [[5, 8]],
                    "summary": {
                        "covered_lines": 4,
                        "num_statements": 5,
                        "covered_branches": 2,
                        "num_branches": 3,
                    },
                },
                "C:\\runner\\work\\companion\\bitcoin_audit_worker\\repro_runner.py": {
                    "executed_lines": [10, 11],
                    "missing_lines": [],
                    "executed_branches": [],
                    "missing_branches": [],
                },
                "fuzzer/bitcoin_fuzz_lab/cli.py": {
                    "executed_lines": [1],
                    "missing_lines": [2, 3],
                    "executed_branches": [],
                    "missing_branches": [[1, 2]],
                },
            }
        }
        parsed = cs.parse_coverage_json(payload, repo_root=fake_root)
        self.assertIn("src/bitcoin_review_bot/prompt.py", parsed)
        self.assertIn("companion/bitcoin_audit_worker/repro_runner.py", parsed)
        self.assertIn("fuzzer/bitcoin_fuzz_lab/cli.py", parsed)

        prompt_cov = parsed["src/bitcoin_review_bot/prompt.py"]
        self.assertEqual(prompt_cov.covered_lines_count, 4)
        self.assertEqual(prompt_cov.total_lines_count, 5)
        self.assertEqual(prompt_cov.covered_branches_count, 2)
        self.assertEqual(prompt_cov.total_branches_count, 3)

        fuzzer_cov = parsed["fuzzer/bitcoin_fuzz_lab/cli.py"]
        self.assertEqual(fuzzer_cov.covered_lines_count, 1)
        self.assertEqual(fuzzer_cov.total_lines_count, 3)
        self.assertEqual(fuzzer_cov.total_branches_count, 1)

    def test_diff_line_intersection_and_branch_formatting(self) -> None:
        diff = textwrap.dedent(
            """\
            diff --git a/src/bitcoin_review_bot/prompt.py b/src/bitcoin_review_bot/prompt.py
            --- a/src/bitcoin_review_bot/prompt.py
            +++ b/src/bitcoin_review_bot/prompt.py
            @@ -10,0 +12,4 @@
            +    a = 1
            +    if cond:
            +        return 2
            +    return 3
            diff --git a/tests/unit/test_prompt.py b/tests/unit/test_prompt.py
            --- a/tests/unit/test_prompt.py
            +++ b/tests/unit/test_prompt.py
            @@ -1 +1 @@
            +pass
            """
        )
        diff_lines = cs.parse_diff_changed_lines(diff)
        self.assertEqual(diff_lines, {"src/bitcoin_review_bot/prompt.py": {12, 13, 14, 15}})

        files_cov = cs.parse_coverage_json(
            {
                "files": {
                    "src/bitcoin_review_bot/prompt.py": {
                        "executed_lines": [1, 12, 13, 15],
                        "missing_lines": [14, 30],
                        "executed_branches": [[13, 15], [99, 100]],
                        "missing_branches": [[13, 14], [13, -10], [99, 101]],
                        "summary": {
                            "covered_lines": 4,
                            "num_statements": 6,
                            "covered_branches": 2,
                            "num_branches": 5,
                        },
                    }
                }
            }
        )
        md = cs.render_coverage_markdown(files_cov, diff_lines, base="abc123", head="def456")

        # Package summary
        self.assertIn("`src/bitcoin_review_bot` | 66.7% (4/6) | 40.0% (2/5)", md)
        # Diff coverage: 3/4 lines (75.0%), 1/3 branches (33.3%), missed line 14, missed branches 13->-10, 13->14
        self.assertIn("`src/bitcoin_review_bot/prompt.py` | 75.0% (3/4) | 33.3% (1/3) | 14 | 13->-10, 13->14", md)
        # Security-critical modules table includes prompt.py and others
        self.assertIn("### Security-Critical Modules", md)
        self.assertIn("`companion/bitcoin_audit_worker/repro_runner.py`", md)

    def test_format_missed_lines_and_branches_truncation(self) -> None:
        self.assertEqual(cs.format_missed_lines([]), "-")
        self.assertEqual(cs.format_missed_lines([1, 2, 3, 5, 7, 8]), "1-3, 5, 7-8")
        many_lines = list(range(1, 30, 2))
        truncated_lines = cs.format_missed_lines(many_lines, limit=3)
        self.assertIn("(+12 more)", truncated_lines)

        self.assertEqual(cs.format_missed_branches([]), "-")
        many_branches = [(i, i + 1) for i in range(1, 10)]
        truncated_branches = cs.format_missed_branches(many_branches, limit=2)
        self.assertIn("1->2, 2->3, ... (+7 more)", truncated_branches)

    def test_empty_diff_and_missing_coverage_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            rc = cs.main(
                [
                    "--repo-root",
                    tmp,
                    "--coverage-json",
                    "missing.json",
                    "--summary-file",
                    str(summary_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertIn("Coverage file not found", summary_path.read_text(encoding="utf-8"))

        md = cs.render_coverage_markdown({}, {})
        self.assertIn("No production `.py` lines changed in diff", md)

    def test_cli_end_to_end_with_git_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pkg = repo / "src" / "bitcoin_review_bot"
            pkg.mkdir(parents=True)
            mod = pkg / "tools.py"
            mod.write_text("def f(x):\n    return x\n", encoding="utf-8")

            _git(repo, "init")
            _git(repo, "config", "user.email", "ci@example.invalid")
            _git(repo, "config", "user.name", "CI")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            mod.write_text(
                "def f(x):\n    if x > 0:\n        return 1\n    return 0\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "head")

            cov_json = repo / "coverage.json"
            cov_json.write_text(
                json.dumps(
                    {
                        "files": {
                            "src/bitcoin_review_bot/tools.py": {
                                "executed_lines": [1, 2, 3],
                                "missing_lines": [4],
                                "executed_branches": [[2, 3]],
                                "missing_branches": [[2, 4]],
                                "summary": {
                                    "covered_lines": 3,
                                    "num_statements": 4,
                                    "covered_branches": 1,
                                    "num_branches": 2,
                                },
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            summary_path = repo / "step_summary.md"
            rc = cs.main(
                [
                    "--repo-root",
                    str(repo),
                    "--coverage-json",
                    "coverage.json",
                    "--base",
                    base_sha,
                    "--head",
                    "HEAD",
                    "--summary-file",
                    str(summary_path),
                ]
            )
            self.assertEqual(rc, 0)
            md = summary_path.read_text(encoding="utf-8")
            self.assertIn("`src/bitcoin_review_bot/tools.py` | 66.7% (2/3) | 50.0% (1/2) | 4 | 2->4", md)


if __name__ == "__main__":
    unittest.main()
