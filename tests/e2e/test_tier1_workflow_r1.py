"""Tier 1 Category-Partition E2E tests for R1 GitHub Actions workflows (F1–F4, 20 tests)."""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import (  # noqa: E402
    E2EWorkspace,
    check_bash_balance,
    eval_upstream_labels_jq,
    parse_yaml,
    resolve_r1_repo_dir,
    validate_ntfy_step_logic,
)


def _git_r1(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(repo_dir),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


class TestTier1WorkflowR1(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.repo_dir = resolve_r1_repo_dir()
        cls.workflows_dir = cls.repo_dir / ".github" / "workflows"
        cls.review_yml_path = cls.workflows_dir / "review-upstream-merges.yml"
        cls.cleanup_yml_path = cls.workflows_dir / "cleanup-review-branches.yml"

    def _load_review_yml(self) -> tuple[str, dict]:
        self.assertTrue(self.review_yml_path.is_file(), f"Missing {self.review_yml_path}")
        raw = self.review_yml_path.read_text(encoding="utf-8")
        return raw, parse_yaml(raw)

    def _load_cleanup_yml(self) -> tuple[str, dict]:
        self.assertTrue(self.cleanup_yml_path.is_file(), f"Missing {self.cleanup_yml_path}")
        raw = self.cleanup_yml_path.read_text(encoding="utf-8")
        return raw, parse_yaml(raw)

    # --- F1: Remove .github/scripts/ (5 tests) ---
    def test_f1_scripts_directory_absent_on_disk(self) -> None:
        scripts_dir = self.repo_dir / ".github" / "scripts"
        self.assertFalse(scripts_dir.exists(), f"{scripts_dir} must be deleted")

    def test_f1_git_ls_files_no_scripts_tracked(self) -> None:
        proc = _git_r1(self.repo_dir, "ls-files", ".github/scripts")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "", msg=f"Tracked files remain under .github/scripts: {proc.stdout}")

    def test_f1_git_head_clean_removal_committed(self) -> None:
        proc = _git_r1(self.repo_dir, "ls-tree", "-r", "--name-only", "HEAD", ".github/scripts")
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "", msg=f"HEAD tree still contains .github/scripts: {proc.stdout}")

    def test_f1_no_workflow_references_github_scripts(self) -> None:
        for yml in self.workflows_dir.glob("*.yml"):
            if yml.name == "ci.yml":
                continue
            text = yml.read_text(encoding="utf-8")
            self.assertNotIn(".github/scripts", text, msg=f"{yml.name} references .github/scripts")

    def test_f1_no_review_py_in_github_dir(self) -> None:
        github_dir = self.repo_dir / ".github"
        matches = [
            p for p in github_dir.rglob("*.py")
            if p.name in ("review.py", "run_reviewer.py", "finalize_review.py") or "reviewer" in p.as_posix().lower()
        ]
        self.assertEqual(matches, [], msg=f"Reviewer python files still in .github/: {matches}")

    # --- F2: Refactor review-upstream-merges.yml (5 tests) ---
    def test_f2_workflow_yaml_parses_and_uses_workflow_dispatch_only(self) -> None:
        raw, wf = self._load_review_yml()
        on_block = wf.get("on", {})
        self.assertIsInstance(on_block, dict)
        self.assertIn("workflow_dispatch", on_block)
        self.assertNotIn("schedule", on_block)
        self.assertIn("rewind_merges", on_block["workflow_dispatch"].get("inputs", {}))
        self.assertRegex(raw, r"(?m)^\s*#\s*TODO:.*schedule|^\s*#\s*schedule:")

    def test_f2_workflow_has_zero_ai_calls_or_secrets(self) -> None:
        raw, wf = self._load_review_yml()
        for forbidden in (
            "DEEPSEEK_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "AI_API_KEY",
            "GROK_API_KEY",
            "run_reviewer",
            "finalize_review",
            "reviewer/",
        ):
            self.assertNotIn(forbidden, raw, msg=f"Forbidden AI reference {forbidden!r} in review-upstream-merges.yml")
        steps = wf["jobs"]["sync-merges"]["steps"]
        self.assertGreaterEqual(len(steps), 3)
        for step in steps:
            if "run" in step:
                ok, err = check_bash_balance(step["run"])
                self.assertTrue(ok, msg=f"Step {step.get('name')} unbalanced bash: {err}")

    def test_f2_workflow_creates_review_base_and_merge_branches(self) -> None:
        raw, _ = self._load_review_yml()
        self.assertIn("BASE_BRANCH=\"review/base-${SHORT_SHA}\"", raw)
        self.assertIn("HEAD_BRANCH=\"review/merge-${SHORT_SHA}\"", raw)
        self.assertIn("${SHA}^1:refs/heads/${BASE_BRANCH}", raw)
        self.assertIn("${SHA}:refs/heads/${HEAD_BRANCH}", raw)
        self.assertIn("gh pr create", raw)

    def test_f2_workflow_copies_upstream_labels_and_attaches_needs_audit(self) -> None:
        raw, wf = self._load_review_yml()
        create_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if s.get("id") == "create_prs")
        self.assertEqual(create_step["env"].get("QUEUE_LABEL"), "${{ vars.QUEUE_LABEL || 'needs-audit' }}")
        self.assertIn("copy_upstream_labels", raw)
        self.assertIn("attach_queue_label", raw)
        self.assertIn('copy_upstream_labels "$PR_URL" "$SHA" "$TITLE" || true', raw)
        self.assertIn('attach_queue_label "$PR_URL" "$QUEUE_LABEL"', raw)
        # Verify jq semantic filter preserves normal labels and drops excluded ones
        sample = eval_upstream_labels_jq(
            [
                {"name": "Validation", "color": "0e8a16", "description": "Consensus validation"},
                {"name": "Needs backport", "color": "d93f0b", "description": "Backport"},
                {"name": "help wanted", "color": "008672", "description": "Help"},
            ]
        )
        self.assertEqual([x["name"] for x in sample], ["Validation"])

    def test_f2_workflow_advances_upstream_tracker_with_ancestor_check(self) -> None:
        raw, _ = self._load_review_yml()
        self.assertIn("origin/upstream-tracker", raw)
        self.assertIn("git merge-base --is-ancestor", raw)
        self.assertIn('git push origin "${target_sha}:refs/heads/upstream-tracker"', raw)

    # --- F3: Contentless ntfy signal in workflow (5 tests) ---
    def test_f3_workflow_sends_ntfy_post_when_created_count_positive(self) -> None:
        raw, wf = self._load_review_yml()
        steps = wf["jobs"]["sync-merges"]["steps"]
        ntfy_step = next((s for s in steps if "ntfy" in str(s.get("name", "")).lower()), None)
        self.assertIsNotNone(ntfy_step, "Missing ntfy wake-up step")
        cond = str(ntfy_step.get("if", ""))
        self.assertIn("steps.create_prs.outputs.created_count != '0'", cond)
        self.assertIn("steps.create_prs.outputs.created_count != ''", cond)
        self.assertIn("-X POST", ntfy_step["run"])

    def test_f3_workflow_ntfy_signal_is_contentless(self) -> None:
        _, wf = self._load_review_yml()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        run_script = ntfy_step["run"]
        self.assertIn("Content-Length: 0", run_script)
        for leaked in ("$PR_TITLE", "$PR_BODY", "$PR_URL", "$TITLE", "$BODY", "$SHA", "-d ", "--data"):
            self.assertNotIn(leaked, run_script, msg=f"ntfy signal must be contentless, found {leaked!r}")

    def test_f3_workflow_ntfy_uses_private_topic_from_secrets_or_vars(self) -> None:
        _, wf = self._load_review_yml()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        env = ntfy_step.get("env", {})
        self.assertIn("secrets.NTFY_URL", str(env.get("NTFY_URL", "")))
        self.assertIn("secrets.NTFY_TOPIC", str(env.get("NTFY_TOPIC", "")))
        with E2EWorkspace() as ws:
            res = validate_ntfy_step_logic(
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="priv-topic-99",
                ntfy_token="tok99",
                created_count=1,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            self.assertTrue(res["sent"])
            self.assertEqual(res["http_code"], 200)
            self.assertEqual(ws.mock_ntfy.state.post_events[0].path, "/priv-topic-99")
            self.assertEqual(ws.mock_ntfy.state.post_events[0].body, "")

    def test_f3_workflow_ntfy_supports_optional_bearer_auth(self) -> None:
        _, wf = self._load_review_yml()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        env = ntfy_step.get("env", {})
        self.assertIn("secrets.NTFY_TOKEN", str(env.get("NTFY_TOKEN", "")))
        self.assertIn("Authorization: Bearer", ntfy_step["run"])
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.expected_bearer_token = "secret-ntfy-bearer"
            res = validate_ntfy_step_logic(
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="priv-auth",
                ntfy_token="secret-ntfy-bearer",
                created_count=2,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            self.assertEqual(res["http_code"], 200)

    def test_f3_workflow_ntfy_is_fail_soft(self) -> None:
        _, wf = self._load_review_yml()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        run_script = ntfy_step["run"]
        self.assertIn("|| curl_rc=$?", run_script)
        self.assertIn("exit 0", run_script)
        with E2EWorkspace() as ws:
            ws.mock_ntfy.state.post_faults.append(500)
            res = validate_ntfy_step_logic(
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="priv-failsoft",
                ntfy_token="",
                created_count=1,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res.get("fail_soft"))

    # --- F4: Preserve other workflows (5 tests) ---
    def test_f4_cleanup_review_branches_workflow_exists_and_valid_yaml(self) -> None:
        _, wf = self._load_cleanup_yml()
        self.assertIn("workflow_dispatch", wf.get("on", {}))
        self.assertIn("cleanup", wf.get("jobs", {}))

    def test_f4_cleanup_workflow_targets_only_review_branches(self) -> None:
        raw, wf = self._load_cleanup_yml()
        run_script = wf["jobs"]["cleanup"]["steps"][0]["run"]
        self.assertIn("^review/(merge|base)-[0-9a-f]{7,40}$", run_script)
        self.assertIn("matching-refs/heads/review/", raw)

    def test_f4_cleanup_workflow_has_no_ai_calls(self) -> None:
        raw, _ = self._load_cleanup_yml()
        for forbidden in ("DEEPSEEK_API_KEY", "GEMINI_API_KEY", "AI_API_KEY", "agy", ".github/scripts"):
            self.assertNotIn(forbidden, raw)

    def test_f4_ci_yml_not_added_or_copied_from_upstream(self) -> None:
        ci_yml = self.workflows_dir / "ci.yml"
        if ci_yml.exists():
            # Verify ci.yml was not modified in the refactor commit
            proc = _git_r1(self.repo_dir, "log", "-n", "1", "--name-only", "--format=")
            self.assertEqual(proc.returncode, 0)
            changed = proc.stdout.splitlines()
            self.assertNotIn(".github/workflows/ci.yml", changed)

    def test_f4_r1_repo_has_clean_working_tree_and_commits(self) -> None:
        status = _git_r1(self.repo_dir, "status", "--porcelain")
        self.assertEqual(status.returncode, 0, msg=status.stderr)
        self.assertEqual(status.stdout.strip(), "", msg=f"R1 working tree is dirty:\n{status.stdout}")
        log = _git_r1(self.repo_dir, "log", "-n", "1", "--oneline")
        self.assertEqual(log.returncode, 0)
        self.assertNotEqual(log.stdout.strip(), "")
