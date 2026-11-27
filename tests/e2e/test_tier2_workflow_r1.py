"""Tier 2 Boundary & Security E2E tests for R1 GitHub Actions workflows (F1–F4, 20 tests)."""

from __future__ import annotations

import re
import socket
import subprocess
import sys
import unittest
from pathlib import Path

_E2E_DIR = Path(__file__).resolve().parent
if str(_E2E_DIR) not in sys.path:
    sys.path.insert(0, str(_E2E_DIR))

from harness import (  # noqa: E402
    E2EWorkspace,
    eval_existing_pr_jq,
    eval_upstream_labels_jq,
    parse_yaml,
    resolve_r1_repo_dir,
    simulate_review_upstream_merges,
    validate_ntfy_step_logic,
    validate_rewind_merges_bash_rule,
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


class TestTier2WorkflowR1(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.repo_dir = resolve_r1_repo_dir()
        cls.workflows_dir = cls.repo_dir / ".github" / "workflows"
        cls.review_yml_path = cls.workflows_dir / "review-upstream-merges.yml"
        cls.cleanup_yml_path = cls.workflows_dir / "cleanup-review-branches.yml"

    def _review_raw_and_parsed(self) -> tuple[str, dict]:
        raw = self.review_yml_path.read_text(encoding="utf-8")
        return raw, parse_yaml(raw)

    # --- F1 (5 tests) ---
    def test_f1_no_hidden_or_backup_scripts_under_github(self) -> None:
        github_dir = self.repo_dir / ".github"
        suspicious = [
            p for p in github_dir.rglob("*")
            if p.is_file() and (
                ".scripts" in p.as_posix().lower()
                or "scripts.bak" in p.as_posix().lower()
                or p.name.endswith((".bak", ".orig", ".old"))
            )
        ]
        self.assertEqual(suspicious, [], msg=f"Suspicious backup/hidden scripts found: {suspicious}")

    def test_f1_scripts_not_restored_in_workflow_steps(self) -> None:
        raw, _ = self._review_raw_and_parsed()
        for pat in ("git checkout", "git restore", ".github/scripts", "curl ", "wget "):
            if pat in ("curl ", "wget "):
                # curl is only allowed in the contentless ntfy step, not downloading scripts
                for line in raw.splitlines():
                    if "curl" in line:
                        self.assertNotIn(".py", line)
                        self.assertNotIn("scripts", line)
            else:
                self.assertNotIn(pat, raw, msg=f"Unexpected {pat!r} in review-upstream-merges.yml")

    def test_f1_no_pip_install_or_external_deps_in_workflow(self) -> None:
        for yml_path in (self.review_yml_path, self.cleanup_yml_path):
            raw = yml_path.read_text(encoding="utf-8")
            for forbidden in ("pip install", "pip3 install", "setup-python", "uv pip", "poetry "):
                self.assertNotIn(forbidden, raw, msg=f"{yml_path.name} must not install Python deps ({forbidden})")

    def test_f1_github_dir_contains_only_expected_workflows(self) -> None:
        ymls = sorted(p.name for p in self.workflows_dir.glob("*.yml"))
        for expected in ("cleanup-review-branches.yml", "review-upstream-merges.yml"):
            self.assertIn(expected, ymls)
        unexpected_review_ymls = [
            name for name in ymls
            if name not in ("ci.yml", "cleanup-review-branches.yml", "review-upstream-merges.yml")
        ]
        self.assertEqual(unexpected_review_ymls, [], msg=f"Unexpected workflow files: {unexpected_review_ymls}")

    def test_f1_scripts_path_absent_across_all_recent_r1_commits(self) -> None:
        # Find commits from the refactor onwards and verify .github/scripts was never re-added after deletion
        del_log = _git_r1(self.repo_dir, "log", "-n", "1", "--format=%H", "--diff-filter=D", "--", ".github/scripts")
        self.assertEqual(del_log.returncode, 0, msg=del_log.stderr)
        del_sha = del_log.stdout.strip()
        self.assertNotEqual(del_sha, "", "Expected a deletion commit removing .github/scripts")
        revs = _git_r1(self.repo_dir, "rev-list", f"{del_sha}^..HEAD").stdout.splitlines()
        # Check del_sha through HEAD (excluding parent before deletion)
        revs_after = _git_r1(self.repo_dir, "rev-list", f"{del_sha}..HEAD").stdout.splitlines()
        for rev in [del_sha, *revs_after]:
            tree = _git_r1(self.repo_dir, "ls-tree", "-r", "--name-only", rev.strip(), ".github/scripts")
            self.assertEqual(tree.stdout.strip(), "", msg=f".github/scripts present in commit {rev}")

    # --- F2 (5 tests) ---
    def test_f2_rewind_merges_validation_rejects_out_of_range_and_injection(self) -> None:
        _, wf = self._review_raw_and_parsed()
        create_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if s.get("id") == "create_prs")
        script = create_step["run"]
        for valid in ("0", "1", "5"):
            self.assertTrue(validate_rewind_merges_bash_rule(script, valid), msg=f"Should accept {valid!r}")
        for invalid in ("-1", "6", "10", "0; rm -rf /", "$(id)", "abc", ""):
            self.assertFalse(validate_rewind_merges_bash_rule(script, invalid), msg=f"Should reject {invalid!r}")

    def test_f2_max_prs_per_run_caps_at_5_on_large_backlog(self) -> None:
        with E2EWorkspace() as ws:
            ws.seed_repo.create_branch("upstream-tracker", "master")
            for i in range(7):
                ws.seed_repo.add_upstream_merge(
                    feature_files={f"src/file_{i}.cpp": f"int f{i}() {{ return {i}; }}\n"},
                    merge_title=f"Merge bitcoin/bitcoin#{31000 + i}: Feature {i}",
                )
            res = simulate_review_upstream_merges(
                workflow_path=self.review_yml_path,
                seed_repo=ws.seed_repo,
                github_url=ws.mock_github.url,
                owner_repo=ws.owner_repo,
                cert_pem=ws.cert_bundle.cert_pem,
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="r1-cap",
            )
            self.assertEqual(res.created_count, 5)
            self.assertEqual(len(ws.mock_github.state.prs.get(ws.owner_repo, {})), 5)

    def test_f2_label_filter_excludes_all_needs_backport_and_help_wanted_variants(self) -> None:
        filtered = eval_upstream_labels_jq(
            [
                {"name": "help wanted", "color": "111111", "description": "skip"},
                {"name": "Help Wanted", "color": "222222", "description": "skip"},
                {"name": "Needs backport", "color": "333333", "description": "skip"},
                {"name": "Needs-backport 27.x", "color": "444444", "description": "skip"},
                {"name": "needs backport to 28", "color": "555555", "description": "skip"},
                {"name": "NEEDS-BACKPORT", "color": "666666", "description": "skip"},
                {"name": None, "color": "777777", "description": "skip"},
                {"name": "", "color": "888888", "description": "skip"},
                {"name": "P2P", "color": "invalid_hex", "description": "X" * 150},
            ]
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["name"], "P2P")
        self.assertEqual(filtered[0]["color"], "ededed")
        self.assertEqual(len(filtered[0]["description"]), 100)

    def test_f2_existing_pr_check_ignores_cross_repo_spoof_pr(self) -> None:
        raw, _ = self._review_raw_and_parsed()
        self.assertIn("isCrossRepository == false", raw)
        spoof_only = [{"url": "https://github.com/attacker/repo/pull/99", "isCrossRepository": True}]
        self.assertEqual(eval_existing_pr_jq(spoof_only), "")
        mixed = [
            {"url": "https://github.com/attacker/repo/pull/99", "isCrossRepository": True},
            {"url": "https://github.com/BTC4Peace/bitcoin-agentic-workflow/pull/100", "isCrossRepository": False},
        ]
        self.assertEqual(
            eval_existing_pr_jq(mixed),
            "https://github.com/BTC4Peace/bitcoin-agentic-workflow/pull/100",
        )

    def test_f2_pr_title_256_and_body_65000_truncation_guards(self) -> None:
        with E2EWorkspace() as ws:
            ws.seed_repo.create_branch("upstream-tracker", "master")
            long_title = "Merge bitcoin/bitcoin#31999: " + ("A" * 350)
            long_body = "B" * 70_000
            ws.seed_repo.add_upstream_merge(
                feature_files={"src/long.cpp": "int long_test() { return 1; }\n"},
                merge_title=long_title,
                merge_body=long_body,
            )
            res = simulate_review_upstream_merges(
                workflow_path=self.review_yml_path,
                seed_repo=ws.seed_repo,
                github_url=ws.mock_github.url,
                owner_repo=ws.owner_repo,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            self.assertEqual(res.created_count, 1)
            pr = res.created_prs[0]
            self.assertLessEqual(len(pr["title"]), 256)
            self.assertTrue(pr["title"].endswith("..."))
            self.assertLessEqual(len(pr["body"]), 65_000)
            self.assertIn("[commit message truncated]", pr["body"])

    # --- F3 (5 tests) ---
    def test_f3_ntfy_not_sent_when_zero_new_merges(self) -> None:
        with E2EWorkspace() as ws:
            ws.seed_repo.create_branch("upstream-tracker", "master")
            res = simulate_review_upstream_merges(
                workflow_path=self.review_yml_path,
                seed_repo=ws.seed_repo,
                github_url=ws.mock_github.url,
                owner_repo=ws.owner_repo,
                cert_pem=ws.cert_bundle.cert_pem,
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="r1-zero",
            )
            self.assertEqual(res.created_count, 0)
            self.assertFalse(res.ntfy_outcome["sent"])
            self.assertEqual(len(ws.mock_ntfy.state.post_events), 0)

    def test_f3_ntfy_never_uses_get_or_query_payload(self) -> None:
        _, wf = self._review_raw_and_parsed()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        script = ntfy_step["run"]
        self.assertIn("-X POST", script)
        self.assertNotIn("-X GET", script)
        self.assertNotIn("?", re.search(r'target_url="[^"]+"', script).group(0))
        with E2EWorkspace() as ws:
            validate_ntfy_step_logic(
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="r1-post-only",
                ntfy_token="",
                created_count=1,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            self.assertEqual(len(ws.mock_ntfy.state.post_events), 1)
            self.assertEqual(ws.mock_ntfy.state.post_events[0].query, "")

    def test_f3_ntfy_skipped_gracefully_when_url_or_topic_unset(self) -> None:
        res1 = validate_ntfy_step_logic(ntfy_url="", ntfy_topic="topic", ntfy_token="", created_count=1)
        self.assertFalse(res1["sent"])
        res2 = validate_ntfy_step_logic(ntfy_url="https://ntfy.example", ntfy_topic="", ntfy_token="", created_count=1)
        self.assertFalse(res2["sent"])
        res3 = validate_ntfy_step_logic(ntfy_url="http://insecure.example", ntfy_topic="t", ntfy_token="", created_count=1)
        self.assertFalse(res3["sent"])

    def test_f3_ntfy_connection_refused_or_500_does_not_abort_tracker(self) -> None:
        # Find an unused closed port for connection-refused test
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]
        res = validate_ntfy_step_logic(
            ntfy_url=f"https://127.0.0.1:{closed_port}",
            ntfy_topic="r1-down",
            ntfy_token="",
            created_count=1,
        )
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(res.get("fail_soft"))

    def test_f3_ntfy_never_leaks_gh_token_in_headers_or_body(self) -> None:
        _, wf = self._review_raw_and_parsed()
        ntfy_step = next(s for s in wf["jobs"]["sync-merges"]["steps"] if "ntfy" in str(s.get("name", "")).lower())
        self.assertNotIn("GH_TOKEN", str(ntfy_step))
        self.assertNotIn("GITHUB_TOKEN", str(ntfy_step))
        with E2EWorkspace() as ws:
            validate_ntfy_step_logic(
                ntfy_url=ws.mock_ntfy.url,
                ntfy_topic="r1-noleak",
                ntfy_token="only-ntfy-tok",
                created_count=1,
                cert_pem=ws.cert_bundle.cert_pem,
            )
            ev = ws.mock_ntfy.state.post_events[0]
            self.assertEqual(ev.body, "")
            self.assertEqual(ev.headers.get("Authorization"), "Bearer only-ntfy-tok")

    # --- F4 (5 tests) ---
    def test_f4_cleanup_workflow_refuses_non_review_branches(self) -> None:
        raw = self.cleanup_yml_path.read_text(encoding="utf-8")
        m = re.search(r'\[\[ !\s*"\$BRANCH" =~ (\^review/[^\s]+) \]\]', raw)
        self.assertIsNotNone(m, "Missing branch safety regex in cleanup-review-branches.yml")
        pat = re.compile(m.group(1))
        self.assertIsNotNone(pat.match("review/merge-0123456789ab"))
        self.assertIsNotNone(pat.match("review/base-0123456789ab"))
        for protected in ("master", "main", "upstream-tracker", "release/v28", "review/other-1234567"):
            self.assertIsNone(pat.match(protected), msg=f"Regex must reject {protected!r}")

    def test_f4_cleanup_workflow_uses_pull_request_target_safely(self) -> None:
        raw = self.cleanup_yml_path.read_text(encoding="utf-8")
        wf = parse_yaml(raw)
        on_block = wf.get("on", {})
        # Preserved cleanup workflow uses workflow_dispatch (no untrusted pull_request_target trigger/checkout)
        self.assertNotIn("pull_request_target", on_block)
        self.assertNotIn("actions/checkout", raw)
        self.assertIn("head.repo.full_name == .base.repo.full_name", raw)

    def test_f4_upstream_ci_yml_remains_ignored(self) -> None:
        # Ensure neither refactored workflow invokes or triggers ci.yml
        for p in (self.review_yml_path, self.cleanup_yml_path):
            self.assertNotIn("ci.yml", p.read_text(encoding="utf-8"))

    def test_f4_workflow_uses_pinned_actions_and_explicit_permissions(self) -> None:
        raw, wf = self._review_raw_and_parsed()
        perms = wf.get("permissions", {})
        self.assertEqual(perms.get("contents"), "write")
        self.assertEqual(perms.get("pull-requests"), "write")
        self.assertEqual(perms.get("issues"), "write")
        for step in wf["jobs"]["sync-merges"]["steps"]:
            if "uses" in step:
                uses_val = str(step["uses"])
                self.assertRegex(uses_val, r"@[0-9a-f]{40}\b", msg=f"Unpinned action: {uses_val}")

    def test_f4_advance_tracker_blocks_non_ancestor_rewind_push(self) -> None:
        raw, _ = self._review_raw_and_parsed()
        self.assertIn('git merge-base --is-ancestor "$ORIG_TRACKER" "$target_sha"', raw)
        with E2EWorkspace() as ws:
            # Advance master, set upstream-tracker ahead of rewinded target, verify is-ancestor fails for older commit
            base_sha = ws.seed_repo.rev_parse("master")
            _, newer_sha = ws.seed_repo.add_upstream_merge(
                feature_files={"src/adv.cpp": "int adv = 1;\n"},
                merge_title="Merge bitcoin/bitcoin#31001: Advance",
            )
            ws.seed_repo.create_branch("upstream-tracker", newer_sha)
            anc = _git_r1(ws.seed_repo.repo_dir, "merge-base", "--is-ancestor", newer_sha, base_sha)
            self.assertNotEqual(anc.returncode, 0, "Older base_sha must NOT be considered descendant of newer_sha")
