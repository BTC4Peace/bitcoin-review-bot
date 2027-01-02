"""Unit tests for bitcoin_review_bot.github_app, direct_sync, and sync-upstream CLI."""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_review_bot.cli import main
from bitcoin_review_bot.config import AuditWorkerConfig, BotConfig, ConfigError, DirectSyncConfig, WebhookConfig, load_config
from bitcoin_review_bot.direct_sync import (
    _backfill_auto_resolved_prs,
    _balance_details_tags,
    _call_pipeline_runner,
    _cleanup_stale_fork_branches,
    _extract_auto_resolved_conflict_files_from_body,
    _extract_upstream_pr_labels,
    _fetch_pr_ci_status,
    _format_exc,
    _has_auto_resolved_prs_to_check,
    _is_own_collapsible_review_comment,
    _load_open_target_prs,
    _load_pending_audit,
    _pending_target_pr_cache_path,
    _pending_upstream_cache_path,
    _post_target_pr_review_and_labels,
    _prepare_mirror_commit,
    _prune_expired_pending_audits,
    _publish_branch_and_pr,
    _reconcile_auto_resolved_prs,
    _reconcile_pending_conflicts,
    _resolve_and_compile_check,
    _run_post_review_after_publish,
    _sanitize_commit_message_refs,
    _sanitize_upstream_pr_title,
    _save_pending_audit,
    _verify_auto_resolved_draft_pr_comments,
    _wrap_superseded_review_body,
    enqueue_manual_rereview,
    load_direct_sync_state,
    pending_audits_dir,
    run_direct_sync_cycle,
    save_direct_sync_state,
    state_file_path,
)
from bitcoin_review_bot.git_ops import run_git
from bitcoin_review_bot.github_app import (
    GitHubAppAuthError,
    mint_installation_token,
    sign_rs256_jwt,
)
from bitcoin_review_bot.github_client import GitHubClient, GitHubClientError
from bitcoin_review_bot.models import (
    DynamicVerificationResult,
    PipelineResult,
    PostReviewReport,
    PullRequestInfo,
    TokenUsage,
)
from bitcoin_review_bot.webhook import DiscordWebhookNotifier
from bitcoin_review_bot.prompt import (
    PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT,
    TEST_HARNESS_SYSTEM_PROMPT,
)


def _init_repo(repo_dir: Path, files: dict[str, str], msg: str) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    run_git(["init", "-b", "master"], cwd=repo_dir)
    run_git(["config", "user.name", "Test"], cwd=repo_dir)
    run_git(["config", "user.email", "test@example.com"], cwd=repo_dir)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_git(["add", "."], cwd=repo_dir)
    run_git(["commit", "-m", msg], cwd=repo_dir)
    return run_git(["rev-parse", "HEAD"], cwd=repo_dir).stdout.strip()


def _commit(repo_dir: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_git(["add", "."], cwd=repo_dir)
    run_git(["commit", "-m", msg], cwd=repo_dir)
    return run_git(["rev-parse", "HEAD"], cwd=repo_dir).stdout.strip()


def _write_direct_cfg(
    root: Path,
    *,
    upstream_url: str,
    target_url: str,
    fork_url: str,
    pem_path: Path,
) -> Path:
    cfg_path = root / "config.toml"
    cfg_path.write_text(
        textwrap.dedent(
            f"""
            [repository]
            owner_repo = "example-user/example-workflow"
            clone_dir = "{(root / 'clone').as_posix()}"
            work_dir = "{(root / 'work').as_posix()}"
            clone_url = "{fork_url}"
            github_token_env = "GH_TOKEN"

            [pipeline]
            audit_a = "deepseek_api"
            audit_b = "agy_cli"
            judge = "deepseek_api"

            [backends.deepseek_api]
            kind = "deepseek_api"
            model = "deepseek-reasoner"
            api_url = "https://api.deepseek.com/chat/completions"
            api_key_env = "DEEPSEEK_API_KEY"

            [backends.agy_cli]
            kind = "agy_cli"
            model = "gemini-4-neon-high"
            cli_path = "agy"
            sandbox = true

            [direct_sync]
            upstream_url = "{upstream_url}"
            upstream_branch = "master"
            target_repo = "example-org/example-repo"
            target_base = "master"
            target_url = "{target_url}"
            fork_repo = "example-user/example-workflow"
            branch_prefix = "mirror/pr-"
            max_prs_per_run = 5
            app_client_id = "Iv23liTestClientId"
            app_private_key_path = "{pem_path.as_posix()}"
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return cfg_path


class DirectSyncTests(unittest.TestCase):
    def test_direct_sync_config_validates_and_blocks_pem_inside_clone_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem_ok = root / "secrets" / "github-app.pem"
            pem_ok.parent.mkdir(parents=True, exist_ok=True)
            pem_ok.write_text("dummy", encoding="utf-8")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem_ok,
            )
            cfg = load_config(cfg_path)
            self.assertIsNotNone(cfg.direct_sync)
            assert cfg.direct_sync is not None
            self.assertEqual(cfg.direct_sync.target_repo, "example-org/example-repo")
            self.assertEqual(cfg.direct_sync.fork_repo, "example-user/example-workflow")
            self.assertEqual(cfg.direct_sync.app_client_id, "Iv23liTestClientId")
            self.assertEqual(cfg.direct_sync.app_private_key_path, pem_ok.resolve())

            # Placing .pem inside clone_dir MUST fail with ConfigError
            pem_bad = root / "clone" / "github-app.pem"
            bad_cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem_bad,
            )
            with self.assertRaises(ConfigError):
                load_config(bad_cfg_path)

    def test_sign_rs256_jwt_and_mint_installation_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pem = Path(td) / "github-app.pem"
            pem.write_text("-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----\n", encoding="utf-8")

            fake_proc = mock.Mock(returncode=0, stdout=b"raw-rsa-sig-bytes", stderr=b"")
            with (
                mock.patch("bitcoin_review_bot.github_app.find_openssl", return_value="openssl"),
                mock.patch("bitcoin_review_bot.github_app.subprocess.run", return_value=fake_proc) as run_mock,
            ):
                jwt_tok = sign_rs256_jwt("Iv23liTest", pem, now=1_700_000_000, ttl_s=540)

            parts = jwt_tok.split(".")
            self.assertEqual(len(parts), 3)
            hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
            pld = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
            self.assertEqual(hdr, {"alg": "RS256", "typ": "JWT"})
            self.assertEqual(pld["iss"], "Iv23liTest")
            self.assertEqual(pld["iat"], 1_699_999_940)
            self.assertEqual(pld["exp"], 1_700_000_540)
            self.assertIn("-sign", run_mock.call_args.args[0])

            # Mint installation token flow
            responses = [
                (200, json.dumps({"id": 98765})),
                (201, json.dumps({"token": "ghs_minted_test_tok", "expires_at": "2026-12-01T00:00:00Z"})),
            ]
            with (
                mock.patch("bitcoin_review_bot.github_app.sign_rs256_jwt", return_value="jwt.tok.sig"),
                mock.patch("bitcoin_review_bot.github_app._github_app_request", side_effect=responses) as req_mock,
            ):
                tok, exp = mint_installation_token("Iv23liTest", pem, "example-org/example-repo")
            self.assertEqual(tok, "ghs_minted_test_tok")
            self.assertEqual(exp, "2026-12-01T00:00:00Z")
            self.assertIn("/repos/example-org/example-repo/installation", req_mock.call_args_list[0].args[1])
            self.assertIn("/app/installations/98765/access_tokens", req_mock.call_args_list[1].args[1])

            with self.assertRaises(GitHubAppAuthError):
                sign_rs256_jwt("Iv23liTest", Path(td) / "missing.pem")

    def test_state_persistence_and_prepare_mirror_commit_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            st_path = state_file_path(root / "work")
            self.assertEqual(load_direct_sync_state(st_path)["last_seen_sha"], "")
            sha40 = "a" * 40
            save_direct_sync_state(st_path, {"last_seen_sha": sha40, "conflicts": ["b" * 40]})
            loaded = load_direct_sync_state(st_path)
            self.assertEqual(loaded["last_seen_sha"], sha40)
            self.assertEqual(loaded["conflicts"], ["b" * 40])

            # Build real git repo to exercise fast_path, cherry_picked, empty, and conflict
            repo = root / "repo"
            c0 = _init_repo(repo, {"a.txt": "line1\n", "b.txt": "b1\n"}, "Base")
            c1 = _commit(repo, {"a.txt": "line1\nline2\n"}, "Change A")
            c2 = _commit(repo, {"b.txt": "b1\nb2\n"}, "Change B")

            # Fast path: target_base == base_sha
            mode_fp, fp_sha, _, _ = _prepare_mirror_commit(repo, base_sha=c0, head_sha=c1, target_base_sha=c0)
            self.assertEqual(mode_fp, "fast_path")
            self.assertEqual(fp_sha, c1)

            # Diverged clean cherry-pick: apply c2 (touches b.txt) onto c0 (skipping c1 on a.txt)
            mode_cp, cp_sha, cp_tree, _ = _prepare_mirror_commit(
                repo, base_sha=c1, head_sha=c2, target_base_sha=c0
            )
            self.assertEqual(mode_cp, "cherry_picked")
            self.assertEqual(len(cp_sha), 40)
            self.assertEqual(len(cp_tree), 40)
            cp_log = run_git(["log", "-1", "--format=%B", cp_sha], cwd=repo).stdout
            self.assertIn(f"(cherry picked from commit {c2})", cp_log)

            # Empty cherry-pick: c1 already in c2
            mode_empty, _, _, _ = _prepare_mirror_commit(repo, base_sha=c0, head_sha=c1, target_base_sha=c2)
            self.assertEqual(mode_empty, "empty")

            # Conflict: c3 modifies a.txt differently from c1 on top of c0
            run_git(["checkout", "--detach", c0], cwd=repo)
            c_alt = _commit(repo, {"a.txt": "CONFLICTING\n"}, "Alt A")
            mode_conf, _, _, _ = _prepare_mirror_commit(repo, base_sha=c0, head_sha=c1, target_base_sha=c_alt)
            self.assertEqual(mode_conf, "conflict")

    def test_run_direct_sync_cycle_end_to_end_and_cli_missing_section(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/foo.cpp": "int a = 1;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/foo.cpp": "int a = 2;\n"}, "Update foo")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)

            published_calls: list[dict[str, object]] = []

            def _fake_publish(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                published_calls.append(kwargs)
                return "https://github.com/example-org/example-repo/pull/99"

            def _fake_pipeline(cfg_arg, pr_arg, *, sync_clone=True):  # noqa: ANN001
                return PipelineResult(
                    pr_number=pr_arg.number,
                    final_markdown="## Post-Merge Audit\nLooks good.\nTriage: routine",
                    help_wanted=False,
                    ok=True,
                )

            env = {
                "GH_TOKEN": "ghp_fork_test_tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stdout_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.mint_installation_token",
                    return_value=("ghs_app_tok_123", "2026-12-01T00:00:00Z"),
                ),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token") as revoke_mock,
                mock.patch(
                    "bitcoin_review_bot.direct_sync.GitHubClient._rest_request",
                    return_value=(200, "[]"),
                ),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", side_effect=_fake_publish),
                mock.patch("sys.stdout", stdout_buf),
            ):
                ok = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok)
            self.assertEqual(len(published_calls), 1)
            self.assertEqual(published_calls[0]["mode"], "fast_path")
            self.assertEqual(published_calls[0]["head_sha"], c1)
            self.assertEqual(published_calls[0]["mirror_branch"], f"mirror/pr-{c1[:12]}")
            revoke_mock.assert_called_once_with("ghs_app_tok_123")

            # Local state advanced to c1
            st = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(st["last_seen_sha"], c1)
            self.assertNotIn("ghs_app_tok_123", stdout_buf.getvalue())
            self.assertNotIn("ghp_fork_test_tok", stdout_buf.getvalue())

            # CLI rejects sync-upstream with exit code 2 if [direct_sync] is absent
            no_ds_cfg = root / "no_ds.toml"
            no_ds_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").split("[direct_sync]")[0],
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("sys.stderr", stderr_buf),
            ):
                rc = main(["--config", str(no_ds_cfg), "sync-upstream"])
            self.assertEqual(rc, 2)
            self.assertIn("[direct_sync]", stderr_buf.getvalue())

    def test_dry_run_dedup_matches_across_changed_branch_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/bar.cpp": "int b = 1;\n", "src/baz.cpp": "int z = 1;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/bar.cpp": "int b = 2;\n"}, "Merge bitcoin/bitcoin#37002: Bar")
            c2 = _commit(clone_dir, {"src/baz.cpp": "int z = 2;\n"}, "Merge bitcoin/bitcoin#37003: Baz")
            run_git(["update-ref", "refs/remotes/upstream/master", c2], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            # Change branch_prefix to something different from existing mirror/pr- PR on target_repo
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8").replace('branch_prefix = "mirror/pr-"', 'branch_prefix = "audit/"'),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)

            existing_prs_json = json.dumps(
                [
                    {
                        "html_url": "https://github.com/example-org/example-repo/pull/42",
                        "head": {"ref": f"mirror/pr-{c1[:12]}", "user": {"login": "example-user"}},
                        "body": f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c1}\n",
                    }
                ]
            )
            env = {
                "GH_TOKEN": "ghp_fork_test_tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            stdout_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c2, c0)),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.GitHubClient._rest_request",
                    side_effect=[(200, existing_prs_json), (200, "[]")],
                ),
                mock.patch("sys.stdout", stdout_buf),
            ):
                # max_prs=1 should skip c1 (already mirrored) and still pick up c2!
                ok = run_direct_sync_cycle(cfg, max_prs=1, dry_run=True)

            self.assertTrue(ok)
            out = stdout_buf.getvalue()
            self.assertIn("PR already exists on example-org/example-repo (https://github.com/example-org/example-repo/pull/42); would skip.", out)
            self.assertIn(f"[dry-run] Would audit {c2[:12]}", out)

    def test_sanitize_pr_title_and_cherry_picked_commit_messages(self) -> None:
        self.assertEqual(
            _sanitize_upstream_pr_title(
                "Merge bitcoin/bitcoin#36961: ci: enable `readability-redundant-access-specifiers`"
            ),
            "Merge upstream PR 36961: ci: enable `readability-redundant-access-specifiers`",
        )
        self.assertEqual(
            _sanitize_upstream_pr_title(
                "Merge bitcoin/bitcoin#37000: Revert #36999, GH-42, bitcoin-core/gui#912 and https://github.com/bitcoin-core/secp256k1/pull/123"
            ),
            "Merge upstream PR 37000: Revert PR 36999, PR 42, bitcoin-core/gui PR 912 and bitcoin-core/secp256k1 PR 123",
        )
        self.assertEqual(
            _sanitize_commit_message_refs(
                "Follow-up to #36800 (see https://github.com/bitcoin/bitcoin/pull/36961/files?w=1)\n\n"
                "Fixes #123, Closes GH-42, bitcoin/bitcoin#36961 (#36962), and https://github.com/bitcoin-core/secp256k1/pull/123.\n"
                "Thanks @maflcko and @bitcoin/core.\n"
                "Co-authored-by: Alice <alice@example.com>\n"
                "Note: item #1 stays untouched.\n"
            ),
            "Follow-up to PR 36800 (see upstream PR 36961)\n\n"
            "Fixes PR 123, Closes PR 42, upstream PR 36961 (PR 36962), and bitcoin-core/secp256k1 PR 123.\n"
            "Thanks maflcko and bitcoin/core.\n"
            "Co-authored-by: Alice <alice@example.com>\n"
            "Note: item #1 stays untouched.\n",
        )

        # Verify Case 3 cherry-pick amends noisy commit messages while preserving original author
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            c0 = _init_repo(repo, {"a.txt": "a0\n", "c.txt": "c0\n"}, "Base")
            c1 = _commit(repo, {"a.txt": "a1\n"}, "Skipped upstream commit")

            run_git(["checkout", "-b", "noisy_pr", c1], cwd=repo)
            (repo / "c.txt").write_text("c1\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                [
                    "commit",
                    "--author=Carol <carol@example.com>",
                    "-m",
                    "ci: follow-up to #36961\n\nFixes bitcoin/bitcoin#36961 and https://github.com/bitcoin/bitcoin/issues/36962",
                ],
                cwd=repo,
            )
            run_git(["checkout", "master"], cwd=repo)
            run_git(["merge", "--no-ff", "noisy_pr", "-m", "Merge bitcoin/bitcoin#36999: Noisy"], cwd=repo)
            merge_sha = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode, tip, _, _ = _prepare_mirror_commit(
                repo, base_sha=c1, head_sha=merge_sha, target_base_sha=c0
            )
            self.assertEqual(mode, "cherry_picked")
            author = run_git(["log", "-1", "--format=%an <%ae>", tip], cwd=repo).stdout.strip()
            msg = run_git(["log", "-1", "--format=%B", tip], cwd=repo).stdout
            self.assertEqual(author, "Carol <carol@example.com>")
            self.assertNotIn("bitcoin/bitcoin#36961", msg)
            self.assertNotIn("#36961", msg)
            self.assertNotIn("https://github.com/bitcoin/bitcoin/", msg)
            self.assertIn("PR 36961", msg)
            self.assertIn("upstream PR 36962", msg)

            # Verify Case 1 (fast_path) with a noisy merge commit + clean PR tip falls through to
            # original_commits (avoiding pushing the noisy `Merge bitcoin/bitcoin#...` commit),
            # whereas a noisy PR commit falls all the way through to cherry_picked and gets sanitized.
            run_git(["checkout", "-b", "clean_pr_on_c0", c0], cwd=repo)
            (repo / "clean.txt").write_text("clean\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                ["commit", "--author=Dave <dave@example.com>", "-m", "Clean PR commit"],
                cwd=repo,
            )
            clean_pr_tip = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
            run_git(["checkout", "--detach", c0], cwd=repo)
            run_git(
                ["merge", "--no-ff", "clean_pr_on_c0", "-m", "Merge bitcoin/bitcoin#37901: Clean"],
                cwd=repo,
            )
            noisy_merge_clean_pr = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode_mc, tip_mc, _, _ = _prepare_mirror_commit(
                repo, base_sha=c0, head_sha=noisy_merge_clean_pr, target_base_sha=c0
            )
            self.assertEqual(mode_mc, "original_commits")
            self.assertEqual(tip_mc, clean_pr_tip)

            # Noisy individual commit inside PR branch must bypass BOTH fast_path and original_commits
            run_git(["checkout", "-b", "noisy_pr_on_c0", c0], cwd=repo)
            (repo / "noisy2.txt").write_text("noisy2\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                [
                    "commit",
                    "--author=Eve <eve@example.com>",
                    "-m",
                    "net: follow-up\n\nThanks @sipa, see https://github.com/bitcoin-core/secp256k1/pull/123 and Closes GH-42.",
                ],
                cwd=repo,
            )
            run_git(["checkout", "--detach", c0], cwd=repo)
            run_git(
                ["merge", "--no-ff", "noisy_pr_on_c0", "-m", "Merge bitcoin/bitcoin#37902: Noisy child"],
                cwd=repo,
            )
            noisy_merge_noisy_pr = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode_mn, tip_mn, _, _ = _prepare_mirror_commit(
                repo, base_sha=c0, head_sha=noisy_merge_noisy_pr, target_base_sha=c0
            )
            self.assertEqual(mode_mn, "cherry_picked")
            msg_mn = run_git(["log", "-1", "--format=%B", tip_mn], cwd=repo).stdout
            self.assertNotIn("@sipa", msg_mn)
            self.assertNotIn("https://github.com/bitcoin-core/secp256k1/pull/123", msg_mn)
            self.assertNotIn("GH-42", msg_mn)
            self.assertIn("Thanks sipa", msg_mn)
            self.assertIn("bitcoin-core/secp256k1 PR 123", msg_mn)
            self.assertIn("Closes PR 42", msg_mn)
            self.assertIn("(cherry picked from commit ", msg)

    def test_direct_sync_sanitizes_pr_body_and_cached_comments_preserving_commit_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/foo.cpp": "int a = 1;\n"}, "Base")
            merge_msg = (
                "Merge bitcoin/bitcoin#37103: depends, qt: Add missing <stdlib.h>\n\n"
                "Pull request description:\n\n"
                "  Fixes https://github.com/bitcoin/bitcoin/issues/37101.\n"
                "  See [issue 35275](https://github.com/bitcoin/bitcoin/issues/35275) and bitcoin/bitcoin#37074.\n"
                "  cc @maflcko\n"
            )
            c1 = _commit(clone_dir, {"src/foo.cpp": "int a = 2;\n"}, merge_msg)
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)

            posted_payloads: list[tuple[str, str, object]] = []

            def _fake_rest(self_client, method, path, token, payload=None, **kwargs):  # noqa: ANN001
                posted_payloads.append((method, path, payload))
                if method == "GET" and "/pulls?" in path:
                    return (200, "[]")
                if method == "POST" and path.endswith("/pulls"):
                    return (201, json.dumps({"number": 77, "html_url": "https://github.com/example-org/example-repo/pull/77"}))
                if method == "POST" and path.endswith("/comments"):
                    return (201, json.dumps({"id": 901, "user": {"id": 55, "type": "Bot"}}))
                if method == "GET" and "/labels/" in path:
                    return (200, "{}")
                return (200, "{}")

            def _fake_pipeline(cfg_arg, pr_arg, *, sync_clone=True):  # noqa: ANN001
                # Simulate an audit comment containing unsanitized cross-repo refs (e.g. from cache)
                return PipelineResult(
                    pr_number=pr_arg.number,
                    final_markdown=(
                        "## Summary\n"
                        "Addresses https://github.com/bitcoin/bitcoin/issues/37101 by @hebasto.\n"
                        "Triage: routine"
                    ),
                    help_wanted=False,
                    ok=True,
                )

            env = {
                "GH_TOKEN": "ghp_fork_test_tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.mint_installation_token",
                    return_value=("ghs_app_tok_123", "2026-12-01T00:00:00Z"),
                ),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", wraps=run_git) as git_spy,
                mock.patch.object(GitHubClient, "_rest_request", autospec=True, side_effect=_fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                orig_run_git = run_git

                def _skip_push(args, **kwargs):  # noqa: ANN001
                    if args and args[0] == "push":
                        return subprocess.CompletedProcess(args, 0, "", "")
                    return orig_run_git(args, **kwargs)

                git_spy.side_effect = _skip_push
                ok = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok)
            pr_posts = [p for m, path, p in posted_payloads if m == "POST" and path.endswith("/pulls")]
            comment_posts = [p for m, path, p in posted_payloads if m == "POST" and path.endswith("/comments")]
            self.assertEqual(len(pr_posts), 1)
            self.assertEqual(len(comment_posts), 1)

            pr_body = pr_posts[0]["body"]
            self.assertTrue(pr_body.startswith(f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c1}\n\n"))
            self.assertIn("Fixes `https://github.com/bitcoin/bitcoin/issues/37101`.", pr_body)
            self.assertIn("issue 35275 (`https://github.com/bitcoin/bitcoin/issues/35275`)", pr_body)
            self.assertIn("`bitcoin/bitcoin#37074`.", pr_body)
            self.assertIn("cc `@maflcko`", pr_body)

            comment_body = comment_posts[0]["body"]
            self.assertIn("`https://github.com/bitcoin/bitcoin/issues/37101`", comment_body)
            self.assertIn("`@hebasto`.", comment_body)

            # Target PR review comment helper also neutralizes refs while preserving HTML review marker
            target_posts: list[dict[str, object]] = []

            def _fake_target_rest(self_client, method, path, token, payload=None, **kwargs):  # noqa: ANN001
                if method == "POST" and path.endswith("/comments"):
                    target_posts.append(payload)
                    return (201, json.dumps({"id": 902, "user": {"id": 55, "type": "Bot"}}))
                return (200, "{}")

            with mock.patch.object(GitHubClient, "_rest_request", autospec=True, side_effect=_fake_target_rest):
                _post_target_pr_review_and_labels(
                    cfg,
                    cfg.direct_sync,
                    app_token="ghs_tok",
                    rest_client=GitHubClient(cfg.direct_sync.target_repo),
                    pr_number=42,
                    audit_markdown="See https://github.com/bitcoin/bitcoin/pull/37074 by @maflcko",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha=c1,
                )
            self.assertEqual(len(target_posts), 1)
            t_body = str(target_posts[0]["body"])
            self.assertTrue(t_body.startswith(f"<!-- review-bot-review pr=42 head={c1[:12]} -->\n"))
            self.assertIn("`https://github.com/bitcoin/bitcoin/pull/37074`", t_body)
            self.assertIn("`@maflcko`", t_body)

    def test_preserves_original_commits_and_authors_on_merge_prs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            c0 = _init_repo(repo, {"a.txt": "a0\n", "b.txt": "b0\n", "c.txt": "c0\n"}, "Base")

            # Skipped upstream commit c1 on a.txt (target_base stays at c0)
            c1 = _commit(repo, {"a.txt": "a1\n"}, "Skipped upstream PR")

            # Case 2 (original_commits): PR branched from c0 with 2 commits by Alice and Bob, merged into c1
            run_git(["checkout", "-b", "pr_from_c0", c0], cwd=repo)
            (repo / "b.txt").write_text("b1\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                ["commit", "--author=Alice <alice@example.com>", "-m", "Alice commit 1"],
                cwd=repo,
            )
            (repo / "b.txt").write_text("b2\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                ["commit", "--author=Bob <bob@example.com>", "-m", "Bob commit 2"],
                cwd=repo,
            )
            pr_tip_c0 = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            run_git(["checkout", "master"], cwd=repo)
            run_git(["merge", "--no-ff", "pr_from_c0", "-m", "Merge bitcoin/bitcoin#40001: From c0"], cwd=repo)
            merge_c0 = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode2, tip2, _, _ = _prepare_mirror_commit(
                repo, base_sha=c1, head_sha=merge_c0, target_base_sha=c0
            )
            self.assertEqual(mode2, "original_commits")
            self.assertEqual(tip2, pr_tip_c0)
            authors2 = run_git(
                ["log", "--reverse", "--format=%an <%ae> | %s", f"{c0}..{tip2}"],
                cwd=repo,
            ).stdout.splitlines()
            self.assertEqual(
                authors2,
                [
                    "Alice <alice@example.com> | Alice commit 1",
                    "Bob <bob@example.com> | Bob commit 2",
                ],
            )

            # Case 3 (cherry_picked): PR branched from skipped c1 with 2 commits by Carol & Dave, merged into merge_c0
            run_git(["checkout", "-b", "pr_from_c1", c1], cwd=repo)
            (repo / "c.txt").write_text("c1\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                ["commit", "--author=Carol <carol@example.com>", "-m", "Carol commit 1"],
                cwd=repo,
            )
            (repo / "c.txt").write_text("c2\n", encoding="utf-8")
            run_git(["add", "."], cwd=repo)
            run_git(
                ["commit", "--author=Dave <dave@example.com>", "-m", "Dave commit 2"],
                cwd=repo,
            )
            run_git(["checkout", "master"], cwd=repo)
            run_git(["merge", "--no-ff", "pr_from_c1", "-m", "Merge bitcoin/bitcoin#40002: From c1"], cwd=repo)
            merge_c1 = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode3, tip3, _, _ = _prepare_mirror_commit(
                repo, base_sha=merge_c0, head_sha=merge_c1, target_base_sha=c0
            )
            self.assertEqual(mode3, "cherry_picked")
            authors3 = run_git(
                ["log", "--reverse", "--format=%an <%ae> | %s", f"{c0}..{tip3}"],
                cwd=repo,
            ).stdout.splitlines()
            self.assertEqual(
                authors3,
                [
                    "Carol <carol@example.com> | Carol commit 1",
                    "Dave <dave@example.com> | Dave commit 2",
                ],
            )

    def test_publish_branch_and_pr_auth_headers_comment_cap_and_labels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8").replace(
                    'judge = "deepseek_api"',
                    'judge = "deepseek_api"\nmax_comment_chars = 50',
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None

            git_calls: list[tuple[list[str], dict[str, str]]] = []

            def _fake_run_git(args, *, cwd, env=None, **kwargs):  # noqa: ANN001
                git_calls.append((list(args), dict(env or {})))
                return mock.Mock(returncode=0, stdout="", stderr="")

            rest_calls: list[tuple[str, str, str, object]] = []

            def _fake_rest(method, path, token, *, payload=None, **kwargs):  # noqa: ANN001
                rest_calls.append((method, path, token, payload))
                if method == "POST" and path == "/repos/example-org/example-repo/pulls":
                    return 201, json.dumps({"number": 77, "html_url": "https://github.com/example-org/example-repo/pull/77"})
                if method == "GET" and "/labels/" in path:
                    return 404, "{}"
                return 200, "{}"

            rest_client = GitHubClient("example-org/example-repo", token_env="GH_TOKEN")
            head_sha = "a" * 40
            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_fake_run_git),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
            ):
                pr_url = _publish_branch_and_pr(
                    cfg,
                    cfg.direct_sync,
                    fork_token="ghp_secret_fork_tok",
                    app_token="ghs_secret_app_tok",
                    rest_client=rest_client,
                    mode="fast_path",
                    head_sha=head_sha,
                    target_base_sha="b" * 40,
                    mirror_branch=f"mirror/pr-{head_sha[:12]}",
                    cherry_commit_sha="",
                    cherry_tree_sha="",
                    cherry_msg="",
                    pr_title="[Review] Merge upstream PR 37010: Fix test",
                    pr_body="Upstream commit body",
                    audit_markdown="X" * 200,
                    help_wanted=True,
                    upstream_labels=[{"name": "Tests", "color": "123456", "description": "Test suite"}],
                )

            self.assertEqual(pr_url, "https://github.com/example-org/example-repo/pull/77")
            self.assertEqual(len(git_calls), 1)
            push_args, push_env = git_calls[0]
            # Token must NEVER appear in git argv/URL; must be passed via GIT_CONFIG extraheader
            self.assertNotIn("ghp_secret_fork_tok", " ".join(push_args))
            self.assertEqual(push_env.get("GIT_CONFIG_COUNT"), "1")
            self.assertEqual(push_env.get("GIT_CONFIG_KEY_0"), "http.https://github.com/.extraheader")
            expected_b64 = base64.b64encode(b"x-access-token:ghp_secret_fork_tok").decode("ascii")
            self.assertEqual(push_env.get("GIT_CONFIG_VALUE_0"), f"AUTHORIZATION: basic {expected_b64}")

            pr_call = next(c for c in rest_calls if c[0] == "POST" and c[1] == "/repos/example-org/example-repo/pulls")
            self.assertEqual(pr_call[2], "ghs_secret_app_tok")
            self.assertEqual(pr_call[3]["maintainer_can_modify"], False)  # type: ignore[index]
            self.assertEqual(pr_call[3]["head"], f"example-user:mirror/pr-{head_sha[:12]}")  # type: ignore[index]

            comment_call = next(c for c in rest_calls if c[0] == "POST" and c[1] == "/repos/example-org/example-repo/issues/77/comments")
            self.assertEqual(comment_call[2], "ghs_secret_app_tok")
            self.assertEqual(len(comment_call[3]["body"]), 50)  # type: ignore[index]

            label_attach = next(c for c in rest_calls if c[0] == "POST" and c[1] == "/repos/example-org/example-repo/issues/77/labels")
            self.assertEqual(label_attach[2], "ghs_secret_app_tok")
            self.assertEqual(label_attach[3]["labels"], ["Tests", "audited", "help wanted"])  # type: ignore[index]

    def test_extract_upstream_pr_labels_parsing_fallback_and_filtering(self) -> None:
        rest_client = GitHubClient("example-org/example-repo", token_env="GH_TOKEN")
        issue_payload = json.dumps(
            {
                "labels": [
                    {"name": "Validation", "color": "0e8a16", "description": "Consensus"},
                    {"name": "help wanted", "color": "008672", "description": "Help"},
                    {"name": "Needs backport", "color": "d93f0b", "description": "Backport"},
                    {"name": "Needs-backport (28.x)", "color": "d93f0b", "description": "Backport 28"},
                    {"name": "Tests", "color": "badcolor!", "description": "x" * 150},
                ]
            }
        )
        # 1. Direct parse from Merge bitcoin/bitcoin#36961 title
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(200, issue_payload)) as m_rest:
            labels = _extract_upstream_pr_labels(rest_client, "tok", "a" * 40, "Merge bitcoin/bitcoin#36961: ci")
        self.assertEqual([x["name"] for x in labels], ["Validation", "Tests"])
        self.assertEqual(labels[1]["color"], "ededed")
        self.assertEqual(len(labels[1]["description"]), 100)
        self.assertIn("/repos/bitcoin/bitcoin/issues/36961", m_rest.call_args.args[1])

        # 2. Fallback via /commits/{sha}/pulls when title doesn't match Merge #N
        pulls_resp = json.dumps(
            [
                {"number": 999, "base": {"repo": {"full_name": "other/fork"}}},
                {"number": 37005, "base": {"repo": {"full_name": "bitcoin/bitcoin"}}},
            ]
        )
        with mock.patch.object(
            GitHubClient,
            "_rest_request",
            side_effect=[(200, pulls_resp), (200, issue_payload)],
        ) as m_fb:
            labels_fb = _extract_upstream_pr_labels(rest_client, "tok", "b" * 40, "Direct commit without PR #")
        self.assertEqual([x["name"] for x in labels_fb], ["Validation", "Tests"])
        self.assertIn("/repos/bitcoin/bitcoin/issues/37005", m_fb.call_args_list[1].args[1])

        # 3. 404 returns empty list cleanly
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(404, "{}")):
            self.assertEqual(_extract_upstream_pr_labels(rest_client, "tok", "c" * 40, "Merge #37006: Missing"), [])

    def test_direct_sync_failure_preserves_tracker_and_conflict_records_without_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/a.cpp": "int a = 1;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int a = 2;\n"}, "Merge bitcoin/bitcoin#37100: A=2")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            # 1. Pipeline failure must NOT advance last_seen_sha
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_fail = run_direct_sync_cycle(
                    cfg,
                    pipeline_runner=lambda *a, **k: PipelineResult(pr_number=0, ok=False, error="all failed"),
                )
            self.assertFalse(ok_fail)
            self.assertEqual(load_direct_sync_state(state_file_path(cfg.repository.work_dir))["last_seen_sha"], c0)

            # 2. Publish failure must NOT advance last_seen_sha
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._publish_branch_and_pr",
                    side_effect=RuntimeError("push rejected"),
                ),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_pub_fail = run_direct_sync_cycle(
                    cfg,
                    pipeline_runner=lambda *a, **k: PipelineResult(pr_number=0, final_markdown="OK", ok=True),
                )
            self.assertFalse(ok_pub_fail)
            self.assertEqual(load_direct_sync_state(state_file_path(cfg.repository.work_dir))["last_seen_sha"], c0)

            # 3. Conflict records SHA in conflicts, advances last_seen_sha, and spends 0 AI calls
            run_git(["checkout", "--detach", c0], cwd=clone_dir)
            c_conflict_base = _commit(clone_dir, {"src/a.cpp": "int a = 999;\n"}, "Diverged target base")
            run_git(["update-ref", "refs/remotes/target/master", c_conflict_base], cwd=clone_dir)

            ai_calls = 0

            def _should_not_run(*a, **k):  # noqa: ANN001
                nonlocal ai_calls
                ai_calls += 1
                return PipelineResult(pr_number=0, final_markdown="OK", ok=True)

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c_conflict_base)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_conf = run_direct_sync_cycle(cfg, pipeline_runner=_should_not_run)

            self.assertTrue(ok_conf)
            self.assertEqual(ai_calls, 0)
            st = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(st["last_seen_sha"], c1)
            self.assertIn(c1, st["conflicts"])

    def test_target_pr_priority_trusted_authors_needs_audit_per_pr_cap_and_daily_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"doc/i2p.md": "v1\n"}, "Base")
            c_up = _commit(clone_dir, {"doc/i2p.md": "v2\n"}, "Merge bitcoin/bitcoin#37050: Upstream")
            run_git(["update-ref", "refs/remotes/upstream/master", c_up], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8")
                + '\nreview_target_prs = true\ntrusted_authors = ["trusted_dev"]\ntrusted_author_associations = ["OWNER", "MEMBER"]\nmax_reviews_per_day = 4\nmax_reviews_per_pr = 5\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            self.assertTrue(cfg.direct_sync.review_target_prs)
            self.assertEqual(cfg.direct_sync.trusted_authors, ("trusted_dev",))
            self.assertEqual(cfg.direct_sync.trusted_author_associations, ("OWNER", "MEMBER"))
            self.assertEqual(cfg.direct_sync.max_reviews_per_day, 4)
            self.assertEqual(cfg.direct_sync.max_reviews_per_pr, 5)

            # Reject CONTRIBUTOR in trusted_author_associations (fork inherits ~1000 upstream committers)
            bad_assoc_cfg = root / "bad_assoc.toml"
            bad_assoc_cfg.write_text(
                cfg_path.read_text(encoding="utf-8").replace('["OWNER", "MEMBER"]', '["OWNER", "CONTRIBUTOR"]'),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(bad_assoc_cfg)

            sha_j1 = "1" * 40
            sha_j2 = "2" * 40
            sha_ext = "3" * 40
            sha_capped = "4" * 40
            sha_spam = "5" * 40
            sha_draft = "6" * 40
            sha_bot = "7" * 40
            sha_org = "8" * 40

            target_prs = [
                # Priority 3: non-trusted with needs-audit (PR #15)
                {
                    "number": 15,
                    "state": "open",
                    "draft": False,
                    "title": "External PR with needs-audit",
                    "html_url": "https://github.com/example-org/example-repo/pull/15",
                    "user": {"login": "randomdev", "type": "User"},
                    "labels": [{"name": "needs-audit"}],
                    "head": {"ref": "feat", "sha": sha_ext, "user": {"login": "randomdev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                # Priority 2: trusted author trusted_dev (PR #11, should run BEFORE PR #15!)
                {
                    "number": 11,
                    "state": "open",
                    "draft": False,
                    "title": "doc: state min I2P router versions",
                    "html_url": "https://github.com/example-org/example-repo/pull/11",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "i2p-docs", "sha": sha_j1, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "State min I2P router versions in doc/i2p.md.",
                },
                # Trusted author PR #12 that already hit per-PR cap (5/5) -> must be skipped!
                {
                    "number": 12,
                    "state": "open",
                    "draft": False,
                    "title": "Capped trusted PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/12",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [{"name": "needs-audit"}],
                    "head": {"ref": "capped", "sha": sha_capped, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                # Priority 2: org MEMBER not listed in trusted_authors (PR #13 -> runs after #11, before #15!)
                {
                    "number": 13,
                    "state": "open",
                    "draft": False,
                    "title": "Org member PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/13",
                    "user": {"login": "orgdev", "type": "User"},
                    "author_association": "MEMBER",
                    "labels": [],
                    "head": {"ref": "org-fix", "sha": sha_org, "user": {"login": "orgdev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": None,
                },
                # Untrusted CONTRIBUTOR without needs-audit -> must be skipped!
                {
                    "number": 16,
                    "state": "open",
                    "draft": False,
                    "title": "Spam PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/16",
                    "user": {"login": "spammer", "type": "User"},
                    "author_association": "CONTRIBUTOR",
                    "labels": [],
                    "head": {"ref": "spam", "sha": sha_spam, "user": {"login": "spammer"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                # Draft from trusted author -> must be skipped!
                {
                    "number": 17,
                    "state": "open",
                    "draft": True,
                    "title": "Draft PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/17",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "draft", "sha": sha_draft, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                # Bot PR without needs-audit -> must be skipped!
                {
                    "number": 18,
                    "state": "open",
                    "draft": False,
                    "title": "Bot PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/18",
                    "user": {"login": "review-bot[bot]", "type": "Bot"},
                    "labels": [{"name": "audited"}],
                    "head": {"ref": "sync/pr-abcdef123456", "sha": sha_bot, "user": {"login": "example-user"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
            ]

            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c0,
                    "conflicts": [],
                    "pr_reviews": {"12": {"count": 5, "last_head_sha": "0" * 40}},
                },
            )

            execution_order: list[tuple[str, int, bool]] = []
            seen_bodies: dict[int, str] = {}

            def _fake_pipeline(cfg_arg, pr_arg, *, sync_clone=True, system_prompt="", synthesizer_prompt=""):  # noqa: ANN001
                is_pre_merge = "pre-merge" in system_prompt.lower()
                tag = "upstream" if pr_arg.number == 0 else f"pr#{pr_arg.number}"
                execution_order.append((tag, pr_arg.number, is_pre_merge))
                seen_bodies[pr_arg.number] = pr_arg.body
                return PipelineResult(
                    pr_number=pr_arg.number,
                    final_markdown="Review body.\nTriage: routine",
                    help_wanted=False,
                    ok=True,
                )

            posted_target_prs: list[tuple[int, bool]] = []

            def _fake_post_target(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                posted_target_prs.append((kwargs["pr_number"], kwargs["remove_queue_label"]))

            env = {
                "GH_TOKEN": "ghp_fork_test_tok",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._load_recent_target_prs",
                    return_value=target_prs,
                ) as mock_load_prs,
                mock.patch(
                    "bitcoin_review_bot.direct_sync.GitHubClient._rest_request",
                    return_value=(200, "[]"),
                ),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._publish_branch_and_pr",
                    return_value="https://github.com/example-org/example-repo/pull/99",
                ),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._checkout_target_pr_for_review",
                    side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"]),
                ),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels",
                    side_effect=_fake_post_target,
                ),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok)
            # Target PR reads must use fork_token (user PAT), not the repo-scoped App token,
            # so private org members resolve author_association="MEMBER"/"OWNER".
            mock_load_prs.assert_called_once()
            self.assertEqual(mock_load_prs.call_args.args[1], "ghp_fork_test_tok")
            # Exact priority order: P1 upstream (0) -> P2 trusted trusted_dev (#11) & org MEMBER (#13) -> P3 needs-audit (#15)
            self.assertEqual(
                execution_order,
                [
                    ("upstream", 0, False),
                    ("pr#11", 11, True),
                    ("pr#13", 13, True),
                    ("pr#15", 15, True),
                ],
            )
            self.assertEqual(posted_target_prs, [(11, False), (13, False), (15, True)])
            # Contributor PR descriptions are forwarded cleanly (None coerced to "");
            # P1 upstream PRs forward their synthesized upstream PR body so cherry-picked commits keep full PR context.
            self.assertIn("Upstream commit: https://github.com/bitcoin/bitcoin/commit/", seen_bodies[0])
            self.assertEqual(seen_bodies[11], "State min I2P router versions in doc/i2p.md.")
            self.assertEqual(seen_bodies[13], "")
            self.assertEqual(seen_bodies[15], "")

            st_after = load_direct_sync_state(st_path)
            self.assertEqual(st_after["daily_reviews"]["count"], 4)
            self.assertEqual(st_after["pr_reviews"]["11"], {"count": 1, "last_head_sha": sha_j1})
            self.assertEqual(st_after["pr_reviews"]["13"], {"count": 1, "last_head_sha": sha_org})
            self.assertEqual(st_after["pr_reviews"]["15"], {"count": 1, "last_head_sha": sha_ext})

            # Simulate GitHub removing needs-audit from PR #15 after its review above
            target_prs[0]["labels"] = [{"name": "audited"}]
            # Global daily cap (3/3) now blocks any further review on the same UTC day even if trusted_dev pushes sha_j2!
            target_prs[1]["head"]["sha"] = sha_j2
            execution_order.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_cap = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok_cap)
            self.assertEqual(execution_order, [])

            # Next UTC day resets daily count, so trusted_dev's new commit sha_j2 gets re-reviewed (2/5)!
            st_after["daily_reviews"] = {"date": "2020-01-01", "count": 99}
            save_direct_sync_state(st_path, st_after)
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._checkout_target_pr_for_review",
                    side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"]),
                ),
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels"),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_next = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok_next)
            self.assertEqual(execution_order, [("pr#11", 11, True)])
            st_final = load_direct_sync_state(st_path)
            self.assertEqual(st_final["pr_reviews"]["11"], {"count": 2, "last_head_sha": sha_j2})
            self.assertEqual(st_final["daily_reviews"]["count"], 1)

    def test_wrap_superseded_review_body_balancing_idempotency_and_length_cap(self) -> None:
        # 1. Marked review embeds short commit SHA in summary and preserves nested stats <details>
        marked = (
            "<!-- review-bot-review pr=11 head=abcdef123456 -->\n"
            "## 1. Summary\nLooks good.\n"
            "<details>\n<summary>📊 Token Usage & Review Stats</summary>\nstats\n</details>"
        )
        wrapped = _wrap_superseded_review_body(marked)
        self.assertTrue(wrapped.startswith("<!-- review-bot-superseded -->\n<details>\n"))
        self.assertIn("commit <code>abcdef123456</code>", wrapped)
        self.assertEqual(wrapped.count("<details>"), 2)
        self.assertEqual(wrapped.count("</details>"), 2)
        # Idempotent if already wrapped (including legacy prefix markers)
        self.assertEqual(_wrap_superseded_review_body(wrapped), wrapped)
        legacy_superseded = "<!-- oldbot-superseded -->\n<details><summary>Old</summary>x</details>"
        self.assertEqual(_wrap_superseded_review_body(legacy_superseded), legacy_superseded)
        legacy_marked = "<!-- oldbot-review pr=11 head=fedcba654321 -->\nOld body"
        self.assertIn("commit <code>fedcba654321</code>", _wrap_superseded_review_body(legacy_marked))

        # 2. Legacy review (no commit marker) gets generic summary
        legacy = "## 1. Summary\nLegacy review\n<details><summary>📊 Token Usage & Review Stats</summary>x</details>"
        wrapped_legacy = _wrap_superseded_review_body(legacy)
        self.assertIn("<summary>Superseded automated review — click to expand</summary>", wrapped_legacy)
        self.assertNotIn("<code>", wrapped_legacy)

        # 3. Unmatched </details> outside fences is escaped; tags inside code fences are preserved
        tricky = (
            "Intro </details> stray\n"
            "```html\n</details>\n<details>\n```\n"
            "<details><summary>unclosed inner\n"
            "```cpp\nint x = 1;"
        )
        balanced = _balance_details_tags(tricky)
        self.assertIn("Intro &lt;/details> stray", balanced)
        self.assertIn("```html\n</details>\n<details>\n```", balanced)
        self.assertTrue(balanced.endswith("```\n</details>"))

        # 4. Length cap strictly enforced even with near-limit bodies
        huge = "<!-- review-bot-review pr=11 head=1234567890ab -->\n" + ("A" * 2000) + "\n<details><summary>s</summary>x"
        capped = _wrap_superseded_review_body(huge, max_chars=600)
        self.assertLessEqual(len(capped), 600)
        self.assertTrue(capped.startswith("<!-- review-bot-superseded -->\n<details>\n"))
        self.assertTrue(capped.endswith("\n\n</details>"))
        self.assertIn("... [superseded review truncated]", capped)

    def test_post_target_pr_review_collapses_only_own_prior_reviews_safely(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            ds = cfg.direct_sync
            rest_client = GitHubClient(ds.target_repo, token_env="GH_TOKEN")
            bot_uid = 999001

            # --- Case 1: First-time review (collapse_prior=False, prior_comment_id=None) -> 0 GET/PATCH calls ---
            calls_1: list[tuple[str, str, Any]] = []

            def _rest_first(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                calls_1.append((method, path, payload))
                if method == "POST" and path.endswith("/comments"):
                    return 201, json.dumps({"id": 500, "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"}})
                return 200, "{}"

            with mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_first):
                cid1 = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Review #1\nTriage: routine",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha="a" * 40,
                    prior_comment_id=None,
                    collapse_prior=False,
                )
            self.assertEqual(cid1, 500)
            self.assertTrue(calls_1[0][2]["body"].startswith("<!-- review-bot-review pr=11 head=aaaaaaaaaaaa -->\n"))
            self.assertFalse(any(m in ("GET", "PATCH") and "/comments" in p for m, p, _ in calls_1))

            # --- Case 2: Legacy catch-up scan (prior_comment_id=None, collapse_prior=True) ---
            # Must collapse own legacy + marked reviews, and NEVER touch human (even spoofed!),
            # other bot, already-superseded, cross-PR, or newly posted comment.
            legacy_comments = [
                # Human comment spoofing BOTH markers -> MUST NOT TOUCH
                {
                    "id": 101,
                    "user": {"id": 42, "login": "attacker", "type": "User"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "<!-- review-bot-review pr=11 head=111111111111 -->\n<summary>📊 Token Usage & Review Stats</summary>",
                },
                # Different bot spoofing marker -> MUST NOT TOUCH
                {
                    "id": 102,
                    "user": {"id": 888888, "login": "other[bot]", "type": "Bot"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "<!-- review-bot-review pr=11 head=222222222222 -->\nOther bot",
                },
                # Own legacy review -> MUST COLLAPSE
                {
                    "id": 103,
                    "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "## 1. Summary\nOld review\n<details>\n<summary>📊 Token Usage & Review Stats</summary>\nstats\n</details>",
                },
                # Own already-superseded review -> MUST NOT RE-WRAP
                {
                    "id": 104,
                    "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "<!-- review-bot-superseded -->\n<details><summary>Superseded</summary>old</details>",
                },
                # Own marked review -> MUST COLLAPSE
                {
                    "id": 105,
                    "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "<!-- review-bot-review pr=11 head=bbbbbbbbbbbb -->\nReview #2",
                },
                # Newly posted review itself -> MUST NOT TOUCH
                {
                    "id": 501,
                    "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                    "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                    "body": "<!-- review-bot-review pr=11 head=cccccccccccc -->\nReview #3",
                },
            ]
            patched_2: dict[int, str] = {}

            def _rest_legacy(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                if method == "POST" and path.endswith("/issues/11/comments"):
                    return 201, json.dumps({"id": 501, "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"}})
                if method == "GET" and "/issues/11/comments?per_page=100&page=1" in path:
                    return 200, json.dumps(legacy_comments)
                if method == "PATCH" and "/issues/comments/" in path:
                    cid = int(path.rsplit("/", 1)[-1])
                    patched_2[cid] = payload["body"]
                    return 200, "{}"
                return 200, "{}"

            with mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_legacy):
                cid2 = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Review #3\nTriage: routine",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha="c" * 40,
                    prior_comment_id=None,
                    collapse_prior=True,
                )
            self.assertEqual(cid2, 501)
            self.assertEqual(sorted(patched_2.keys()), [103, 105])
            self.assertTrue(patched_2[103].startswith("<!-- review-bot-superseded -->\n<details>\n"))
            self.assertIn("commit <code>bbbbbbbbbbbb</code>", patched_2[105])

            # --- Case 3: Fast path with prior_comment_id (1 GET, no list scan) + cross-PR tampering immunity ---
            # 3a. Valid prior_comment_id -> 1 GET + 1 PATCH
            calls_3: list[tuple[str, str]] = []

            def _rest_fast(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                calls_3.append((method, path))
                if method == "POST" and path.endswith("/issues/11/comments"):
                    return 201, json.dumps({"id": 502, "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"}})
                if method == "GET" and path.endswith("/issues/comments/501"):
                    return 200, json.dumps(
                        {
                            "id": 501,
                            "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                            "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/11",
                            "body": "<!-- review-bot-review pr=11 head=cccccccccccc -->\nReview #3",
                        }
                    )
                return 200, "{}"

            with mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_fast):
                cid3 = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Review #4\nTriage: routine",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha="d" * 40,
                    prior_comment_id=501,
                    collapse_prior=True,
                )
            self.assertEqual(cid3, 502)
            self.assertIn(("GET", "/repos/example-org/example-repo/issues/comments/501"), calls_3)
            self.assertIn(("PATCH", "/repos/example-org/example-repo/issues/comments/501"), calls_3)
            self.assertFalse(any("/issues/11/comments?per_page" in p for _, p in calls_3))

            # 3b. Tampered prior_comment_id pointing to another PR (#99) -> MUST NOT PATCH
            self.assertFalse(
                _is_own_collapsible_review_comment(
                    {
                        "id": 777,
                        "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"},
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/99",
                        "body": "<!-- review-bot-review pr=99 head=eeeeeeeeeeee -->\nOther PR",
                    },
                    target_repo="example-org/example-repo",
                    pr_number=11,
                    new_comment_id=502,
                    bot_user_id=bot_uid,
                )
            )

            # --- Case 4: Collapse error never breaks posting or loses new_comment_id ---
            def _rest_collapse_boom(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                if method == "POST" and path.endswith("/issues/11/comments"):
                    return 201, json.dumps({"id": 503, "user": {"id": bot_uid, "login": "review-bot[bot]", "type": "Bot"}})
                if method == "GET" and "/issues/comments/502" in path:
                    raise GitHubClientError("GitHub HTTP 502: bad gateway")
                return 200, "{}"

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_collapse_boom),
                mock.patch("sys.stderr", stderr_buf),
            ):
                cid4 = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_secret_tok",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Review #5\nTriage: routine",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha="e" * 40,
                    prior_comment_id=502,
                    collapse_prior=True,
                    secrets=["ghs_secret_tok"],
                )
            self.assertEqual(cid4, 503)
            self.assertIn("failed to collapse superseded review", stderr_buf.getvalue())
            self.assertNotIn("ghs_secret_tok", stderr_buf.getvalue())

            # --- Case 5: State persistence preserves valid last_comment_id and drops invalid values ---
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": "a" * 40,
                    "pr_reviews": {
                        "11": {"count": 2, "last_head_sha": "b" * 40, "last_comment_id": 503},
                        "12": {"count": 1, "last_head_sha": "c" * 40, "last_comment_id": True},
                        "13": {"count": 1, "last_head_sha": "d" * 40, "last_comment_id": -5},
                    },
                },
            )
            loaded = load_direct_sync_state(st_path)
            self.assertEqual(loaded["pr_reviews"]["11"], {"count": 2, "last_head_sha": "b" * 40, "last_comment_id": 503})
            self.assertEqual(loaded["pr_reviews"]["12"], {"count": 1, "last_head_sha": "c" * 40})
            self.assertEqual(loaded["pr_reviews"]["13"], {"count": 1, "last_head_sha": "d" * 40})

    def test_fork_branch_cleanup_safety_retention_fail_closed_and_daily_cadence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"README.md": "base\n"}, "Base")
            run_git(["update-ref", "refs/remotes/upstream/master", c0], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            base_cfg_txt = cfg_path.read_text(encoding="utf-8").replace(
                'fork_repo = "example-user/example-workflow"',
                'fork_repo = "example-user/example-fork"',
            ).replace(
                'branch_prefix = "mirror/pr-"',
                'branch_prefix = "sync/pr-"',
            )
            cfg_path.write_text(
                base_cfg_txt + "\ncleanup_fork_branches = true\nbranch_retention_days = 30\n",
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            ds = cfg.direct_sync
            self.assertTrue(ds.cleanup_fork_branches)
            self.assertEqual(ds.branch_retention_days, 30)
            self.assertEqual(ds.fork_repo, "example-user/example-fork")

            # Reject negative retention and reject cleanup when fork_repo == target_repo
            bad_ret = root / "bad_ret.toml"
            bad_ret.write_text(base_cfg_txt + "\ncleanup_fork_branches = true\nbranch_retention_days = -1\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad_ret)

            bad_same = root / "bad_same.toml"
            bad_same.write_text(
                base_cfg_txt.replace('fork_repo = "example-user/example-fork"', 'fork_repo = "Example-Org/example-repo"')
                + "\ncleanup_fork_branches = true\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(bad_same)

            # Runtime fork-only guard refuses if fork_repo == target_repo without making any API call
            same_ds = DirectSyncConfig(
                target_repo="example-org/example-repo",
                fork_repo="EXAMPLE-ORG/example-repo",
                app_client_id="Iv23li",
                app_private_key_path=pem,
                branch_prefix="sync/pr-",
                cleanup_fork_branches=True,
                branch_retention_days=30,
            )
            rest_client = GitHubClient("example-org/example-repo", token_env="GH_TOKEN")
            with (
                mock.patch.object(GitHubClient, "_rest_request") as mock_req,
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_same, del_same, kept_same = _cleanup_stale_fork_branches(
                    same_ds,
                    fork_token="ghp_tok",
                    rest_client=rest_client,
                )
            self.assertFalse(ok_same)
            self.assertEqual((del_same, kept_same), (0, 0))
            mock_req.assert_not_called()

            # Core behavior: keep active open-PR branch, keep recent closed branch, ignore non-matching,
            # delete expired closed branch strictly on example-user/example-fork (never example-org/example-repo).
            sha_open = "1" * 40
            sha_recent = "2" * 40
            sha_expired = "3" * 40
            now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

            deleted_paths: list[str] = []

            def _fake_rest(method, path, token, **kwargs):  # noqa: ANN001
                self.assertEqual(token, "ghp_fork_secret")
                if method == "GET" and path.startswith("/repos/example-org/example-repo/pulls?state=open"):
                    return (
                        200,
                        json.dumps(
                            [
                                {
                                    "number": 42,
                                    "head": {
                                        "ref": "sync/pr-111111111111",
                                        "repo": {"full_name": "example-user/example-fork"},
                                        "user": {"login": "example-user"},
                                    },
                                }
                            ]
                        ),
                    )
                if method == "GET" and path.startswith("/repos/example-user/example-fork/pulls?state=open"):
                    return (200, "[]")
                if method == "GET" and path == "/repos/example-user/example-fork/git/matching-refs/heads/sync/pr-":
                    return (
                        200,
                        json.dumps(
                            [
                                {"ref": "refs/heads/sync/pr-111111111111", "object": {"type": "commit", "sha": sha_open}},
                                {"ref": "refs/heads/sync/pr-222222222222", "object": {"type": "commit", "sha": sha_recent}},
                                {"ref": "refs/heads/sync/pr-333333333333", "object": {"type": "commit", "sha": sha_expired}},
                                {"ref": "refs/heads/sync/pr-manual-note", "object": {"type": "commit", "sha": sha_expired}},
                                {"ref": "refs/heads/master", "object": {"type": "commit", "sha": sha_expired}},
                            ]
                        ),
                    )
                if method == "GET" and path == f"/repos/example-user/example-fork/git/commits/{sha_recent}":
                    return (200, json.dumps({"committer": {"date": "2026-11-26T00:00:00Z"}}))
                if method == "GET" and path == f"/repos/example-user/example-fork/git/commits/{sha_expired}":
                    return (200, json.dumps({"committer": {"date": "2026-10-15T00:00:00Z"}}))
                if method == "DELETE":
                    self.assertTrue(path.startswith("/repos/example-user/example-fork/git/refs/heads/"))
                    deleted_paths.append(path)
                    return (204, "")
                raise AssertionError(f"Unexpected REST call: {method} {path}")

            # 1. Dry-run makes zero DELETE calls
            with (
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_dry, del_dry, kept_dry = _cleanup_stale_fork_branches(
                    ds,
                    fork_token="ghp_fork_secret",
                    rest_client=rest_client,
                    dry_run=True,
                    now_utc=now,
                )
            self.assertTrue(ok_dry)
            self.assertEqual((del_dry, kept_dry), (1, 2))
            self.assertEqual(deleted_paths, [])

            # 2. Live cleanup deletes ONLY sync/pr-333333333333 on example-user/example-fork
            with (
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_live, del_live, kept_live = _cleanup_stale_fork_branches(
                    ds,
                    fork_token="ghp_fork_secret",
                    rest_client=rest_client,
                    dry_run=False,
                    now_utc=now,
                )
            self.assertTrue(ok_live)
            self.assertEqual((del_live, kept_live), (1, 2))
            self.assertEqual(deleted_paths, ["/repos/example-user/example-fork/git/refs/heads/sync/pr-333333333333"])

            # 3. Fail-closed: if listing open PRs on target_repo fails, delete 0 branches
            deleted_paths.clear()

            def _fail_open_prs(method, path, token, **kwargs):  # noqa: ANN001
                if path.startswith("/repos/example-org/example-repo/pulls?state=open"):
                    raise GitHubClientError("503 unavailable")
                raise AssertionError(f"Should not call {method} {path} after open-PR failure")

            with (
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fail_open_prs),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_fc, del_fc, kept_fc = _cleanup_stale_fork_branches(
                    ds,
                    fork_token="ghp_fork_secret",
                    rest_client=rest_client,
                    now_utc=now,
                )
            self.assertFalse(ok_fc)
            self.assertEqual((del_fc, kept_fc), (0, 0))
            self.assertEqual(deleted_paths, [])

            # 4. Once-per-UTC-day cadence inside run_direct_sync_cycle (even on idle cycle with 0 new merges)
            env = {
                "GH_TOKEN": "ghp_fork_secret",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            cleanup_calls = 0

            def _counted_cleanup(*args, **kwargs):  # noqa: ANN001
                nonlocal cleanup_calls
                cleanup_calls += 1
                return True, 1, 2

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync._cleanup_stale_fork_branches", side_effect=_counted_cleanup),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                self.assertTrue(run_direct_sync_cycle(cfg))
                self.assertTrue(run_direct_sync_cycle(cfg))

            self.assertEqual(cleanup_calls, 1)
            st = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertTrue(bool(st["last_branch_cleanup_date"]))

    def test_empty_reviewed_label_disables_audited_and_recovers_after_state_wipe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"doc/i2p.md": "v1\n"}, "Base")
            c1 = _commit(clone_dir, {"doc/i2p.md": "v2\n"}, "Merge bitcoin/bitcoin#37999: Update doc")
            run_git(["update-ref", "refs/remotes/upstream/master", c0], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            cfg_txt = cfg_path.read_text(encoding="utf-8").replace(
                'queue_label = "needs-audit"',
                'queue_label = "needs-audit"\nreviewed_label = ""',
            )
            if 'reviewed_label = ""' not in cfg_txt:
                cfg_txt = cfg_txt.replace("[repository]\n", '[repository]\nreviewed_label = ""\n')
            cfg_txt += '\nreview_target_prs = true\ntrusted_authors = ["trusted_dev"]\n'
            cfg_path.write_text(cfg_txt, encoding="utf-8")

            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            ds = cfg.direct_sync
            self.assertEqual(cfg.repository.reviewed_label, "")
            rest_client = GitHubClient(ds.target_repo, token_env="GH_TOKEN")

            # 1. Upstream _publish_branch_and_pr with reviewed_label="" must NOT attach "audited"
            pub_calls: list[tuple[str, str, Any]] = []

            def _rest_pub(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                pub_calls.append((method, path, payload))
                if method == "POST" and path.endswith("/pulls"):
                    return 201, json.dumps({"number": 88, "html_url": "https://github.com/example-org/example-repo/pull/88"})
                if method == "GET" and "/labels/" in path:
                    return 200, "{}"
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_pub),
            ):
                _publish_branch_and_pr(
                    cfg,
                    ds,
                    fork_token="ghp_fork",
                    app_token="ghs_app",
                    rest_client=rest_client,
                    mode="fast_path",
                    head_sha=c1,
                    target_base_sha=c0,
                    mirror_branch="sync/pr-" + c1[:12],
                    cherry_commit_sha="",
                    cherry_tree_sha="",
                    cherry_msg="",
                    pr_title="[Review] Test",
                    pr_body="Body",
                    audit_markdown="Review",
                    help_wanted=False,
                    upstream_labels=[{"name": "Docs", "color": "ededed", "description": ""}],
                )
            lbl_post = next(c for c in pub_calls if c[0] == "POST" and c[1].endswith("/issues/88/labels"))
            self.assertEqual(lbl_post[2]["labels"], ["Docs"])

            # 2. Target _post_target_pr_review_and_labels with reviewed_label="" skips POST /labels on routine PR,
            #    still adds "help wanted" when help_wanted=True, and still removes "needs-audit".
            routine_calls: list[tuple[str, str, Any]] = []

            def _rest_target(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                routine_calls.append((method, path, payload))
                if method == "POST" and path.endswith("/comments"):
                    return 201, json.dumps({"id": 600, "user": {"id": 999, "login": "review-bot[bot]", "type": "Bot"}})
                return 200, "{}"

            with mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_target):
                _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_app",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Routine review",
                    help_wanted=False,
                    remove_queue_label=True,
                    head_sha="a" * 40,
                )
            self.assertFalse(any(m == "POST" and p.endswith("/labels") for m, p, _ in routine_calls))
            self.assertTrue(any(m == "DELETE" and "/labels/needs-audit" in p for m, p, _ in routine_calls))

            hw_calls: list[tuple[str, str, Any]] = []

            def _rest_hw(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                hw_calls.append((method, path, payload))
                if method == "POST" and path.endswith("/comments"):
                    return 201, json.dumps({"id": 601, "user": {"id": 999, "login": "review-bot[bot]", "type": "Bot"}})
                return 200, "{}"

            with mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_hw):
                _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_app",
                    rest_client=rest_client,
                    pr_number=11,
                    audit_markdown="Bug review",
                    help_wanted=True,
                    remove_queue_label=False,
                    head_sha="a" * 40,
                )
            hw_post = next(c for c in hw_calls if c[0] == "POST" and c[1].endswith("/issues/11/labels"))
            self.assertEqual(hw_post[2]["labels"], ["help wanted"])

            # 3. State-wipe recovery via existing bot comment marker:
            #    - PR #21 has bot comment matching current head -> skipped (0 AI calls) and backfilled into state
            #    - PR #22 has HUMAN spoofing the marker -> NOT skipped (reviewed normally)
            #    - PR #23 has bot comment for OLDER head -> re-reviewed for new head AND collapse_prior=True!
            sha_21 = "1" * 40
            sha_22 = "2" * 40
            sha_23_old = "3" * 40
            sha_23_new = "4" * 40
            target_prs = [
                {
                    "number": 21,
                    "state": "open",
                    "draft": False,
                    "title": "Already reviewed PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/21",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "b21", "sha": sha_21, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                {
                    "number": 22,
                    "state": "open",
                    "draft": False,
                    "title": "Human spoofed marker PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/22",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "b22", "sha": sha_22, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                {
                    "number": 23,
                    "state": "open",
                    "draft": False,
                    "title": "Updated PR after state wipe",
                    "html_url": "https://github.com/example-org/example-repo/pull/23",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "b23", "sha": sha_23_new, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
            ]
            comments_by_pr = {
                21: [
                    {
                        "id": 701,
                        "user": {"id": 999, "login": "review-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-review pr=21 head={sha_21[:12]} -->\nAlready audited.",
                    }
                ],
                22: [
                    {
                        "id": 702,
                        "user": {"id": 42, "login": "human-spoof", "type": "User"},
                        "body": f"<!-- review-bot-review pr=22 head={sha_22[:12]} -->\nSpoofed.",
                    }
                ],
                23: [
                    {
                        "id": 703,
                        "user": {"id": 999, "login": "review-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-review pr=23 head={sha_23_old[:12]} -->\nOld review.",
                    }
                ],
            }

            def _rest_comments(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                for num, items in comments_by_pr.items():
                    if method == "GET" and f"/issues/{num}/comments" in path:
                        return 200, json.dumps(items)
                return 200, "[]"

            reviewed_prs: list[int] = []
            collapse_flags: dict[int, bool] = {}

            def _fake_pipe(cfg_arg, pr_arg, **kwargs):  # noqa: ANN001
                reviewed_prs.append(pr_arg.number)
                return PipelineResult(pr_number=pr_arg.number, final_markdown="OK\nTriage: routine", ok=True)

            def _fake_post(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                collapse_flags[kwargs["pr_number"]] = bool(kwargs.get("collapse_prior"))
                return 800 + int(kwargs["pr_number"])

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_app", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_comments),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._checkout_target_pr_for_review",
                    side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"]),
                ),
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", side_effect=_fake_post),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipe)

            self.assertTrue(ok)
            self.assertEqual(reviewed_prs, [22, 23])
            self.assertFalse(collapse_flags[22])
            self.assertTrue(collapse_flags[23])
            st_recovered = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(
                st_recovered["pr_reviews"]["21"],
                {"count": 1, "last_head_sha": sha_21, "last_comment_id": 701},
            )
            self.assertEqual(
                st_recovered["pr_reviews"]["23"],
                {"count": 1, "last_head_sha": sha_23_new, "last_comment_id": 823},
            )

    def test_format_exc_and_stale_workflow_original_commits_fallback(self) -> None:
        # 1. _format_exc surfaces CalledProcessError stderr/stdout and caps overly long output
        cpe_str = subprocess.CalledProcessError(
            1,
            ["git", "push"],
            output="",
            stderr="! [remote rejected] refusing to allow PAT to update .github/workflows/ci.yml\n",
        )
        formatted = _format_exc(cpe_str)
        self.assertIn("returned non-zero exit status 1", formatted)
        self.assertIn("refusing to allow PAT to update .github/workflows/ci.yml", formatted)

        cpe_bytes = subprocess.CalledProcessError(1, ["git", "push"], output=b"out detail", stderr=b"")
        self.assertIn("out detail", _format_exc(cpe_bytes))

        cpe_huge = subprocess.CalledProcessError(1, ["git", "push"], stderr="X" * 3000)
        self.assertTrue(_format_exc(cpe_huge).endswith("..."))
        self.assertEqual(_format_exc(RuntimeError("plain")), "plain")

        # 2. _prepare_mirror_commit falls through from original_commits to cherry_picked when
        #    pr_tip_sha carries a stale .github/workflows/ file that the PR itself did not change.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            c_old_base = _init_repo(
                repo,
                {".github/workflows/ci.yml": "version: 1\n", "src/a.cpp": "int a = 1;\n"},
                "Old base with ci.yml v1",
            )
            # Update ci.yml on master (simulating target_base_sha + upstream base_sha)
            c_wf_update = _commit(
                repo,
                {".github/workflows/ci.yml": "version: 2\n"},
                "ci: update workflow to v2",
            )
            c_target = _commit(repo, {"src/target_only.cpp": "int t = 1;\n"}, "Target base extra commit")
            # Upstream base also has ci.yml v2 (different commit from c_target so target_base != base_sha)
            run_git(["checkout", "--detach", c_wf_update], cwd=repo)
            c_up_base = _commit(repo, {"src/up_only.cpp": "int u = 1;\n"}, "Upstream base extra commit")

            # Contributor PR branched from c_old_base (stale ci.yml v1), editing only src/a.cpp
            run_git(["checkout", "--detach", c_old_base], cwd=repo)
            c_pr_tip = _commit(repo, {"src/a.cpp": "int a = 2;\n"}, "net: update a")

            # Upstream merge of c_pr_tip into c_up_base (inherits ci.yml v2; PR diff touches only src/a.cpp)
            run_git(["checkout", "--detach", c_up_base], cwd=repo)
            run_git(
                ["merge", "--no-ff", "-m", "Merge bitcoin/bitcoin#36734: net: update a", c_pr_tip],
                cwd=repo,
            )
            c_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            mode, out_sha, _, _ = _prepare_mirror_commit(
                repo,
                base_sha=c_up_base,
                head_sha=c_merge,
                target_base_sha=c_target,
            )
            self.assertEqual(mode, "cherry_picked")
            self.assertNotEqual(out_sha, c_pr_tip)
            # Replayed commit must keep target_base's ci.yml v2 (zero workflow diff against target_base)
            wf_diff = run_git(
                ["diff", "--name-only", c_target, out_sha, "--", ".github/workflows"],
                cwd=repo,
            ).stdout.strip()
            self.assertEqual(wf_diff, "")
            self.assertEqual(
                run_git(["show", f"{out_sha}:src/a.cpp"], cwd=repo).stdout,
                "int a = 2;\n",
            )

            # 3. Genuine workflow PR (PR itself edits .github/workflows/ci.yml) still uses original_commits
            run_git(["checkout", "--detach", c_wf_update], cwd=repo)
            c_wf_pr_tip = _commit(repo, {".github/workflows/ci.yml": "version: 3\n"}, "ci: bump to v3")
            run_git(["checkout", "--detach", c_up_base], cwd=repo)
            run_git(
                ["merge", "--no-ff", "-m", "Merge bitcoin/bitcoin#37999: ci: bump to v3", c_wf_pr_tip],
                cwd=repo,
            )
            c_wf_merge = run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()

            wf_mode, wf_sha, _, _ = _prepare_mirror_commit(
                repo,
                base_sha=c_up_base,
                head_sha=c_wf_merge,
                target_base_sha=c_target,
            )
            self.assertEqual(wf_mode, "original_commits")
            self.assertEqual(wf_sha, c_wf_pr_tip)

            # 4. run_direct_sync_cycle logs redacted stderr on git push CalledProcessError
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/x.cpp": "int x = 1;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/x.cpp": "int x = 2;\n"}, "Merge bitcoin/bitcoin#37200: x=2")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            stderr_buf = io.StringIO()
            push_err = subprocess.CalledProcessError(
                1,
                ["git", "push"],
                stderr="remote: refusing workflow update (leak=ghp_super_secret_tok)",
            )
            env = {"GH_TOKEN": "ghp_super_secret_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", side_effect=push_err),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", stderr_buf),
            ):
                ok = run_direct_sync_cycle(
                    cfg,
                    pipeline_runner=lambda *a, **k: PipelineResult(pr_number=0, final_markdown="OK", ok=True),
                )
            self.assertFalse(ok)
            err_text = stderr_buf.getvalue()
            self.assertIn("remote: refusing workflow update", err_text)
            self.assertNotIn("ghp_super_secret_tok", err_text)

    def test_pending_audit_cache_reuses_upstream_audit_even_at_daily_cap_and_recovers_partial_publish(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int a = 1;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int a = 2;\n"}, "Merge bitcoin/bitcoin#37300: a=2")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8") + "\nmax_reviews_per_day = 1\n",
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            ai_calls = 0

            def _counting_pipeline(*a, **k):  # noqa: ANN001
                nonlocal ai_calls
                ai_calls += 1
                return PipelineResult(
                    pr_number=0,
                    final_markdown="## Cached Upstream Audit\nVerified.\nTriage: help-wanted",
                    help_wanted=True,
                    ok=True,
                )

            # Cycle 1: AI runs once, daily_count hits 1/1, publish fails -> audit cached locally
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._publish_branch_and_pr",
                    side_effect=RuntimeError("transient 502"),
                ),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok1 = run_direct_sync_cycle(cfg, pipeline_runner=_counting_pipeline)

            self.assertFalse(ok1)
            self.assertEqual(ai_calls, 1)
            st1 = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(st1["last_seen_sha"], c0)
            self.assertEqual(st1["daily_reviews"]["count"], 1)
            cache_file = _pending_upstream_cache_path(cfg.repository.work_dir, c1)
            self.assertTrue(cache_file.is_file())

            # Cycle 2: even at daily_count == max_reviews_per_day (1/1), cached retry runs with 0 AI calls!
            pub_kwargs: list[dict[str, object]] = []

            def _ok_pub(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                pub_kwargs.append(kwargs)
                return "https://github.com/example-org/example-repo/pull/88"

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", side_effect=_ok_pub),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok2 = run_direct_sync_cycle(cfg, pipeline_runner=_counting_pipeline)

            self.assertTrue(ok2)
            self.assertEqual(ai_calls, 1)
            self.assertEqual(len(pub_kwargs), 1)
            self.assertEqual(pub_kwargs[0]["audit_markdown"], "## Cached Upstream Audit\nVerified.\nTriage: help-wanted")
            self.assertTrue(pub_kwargs[0]["help_wanted"])
            self.assertFalse(cache_file.exists())
            st2 = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(st2["last_seen_sha"], c1)
            self.assertEqual(st2["daily_reviews"]["count"], 1)

            # --- Partial publish recovery: POST /pulls succeeds (#77), POST /comments fails -> Cycle 2 resumes! ---
            c2 = _commit(clone_dir, {"src/a.cpp": "int a = 3;\n"}, "Merge bitcoin/bitcoin#37301: a=3")
            run_git(["update-ref", "refs/remotes/upstream/master", c2], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c1], cwd=clone_dir)
            st2["daily_reviews"] = {"date": "2020-01-01", "count": 0}
            save_direct_sync_state(state_file_path(cfg.repository.work_dir), st2)

            ai_calls_partial = 0

            def _partial_pipeline(*a, **k):  # noqa: ANN001
                nonlocal ai_calls_partial
                ai_calls_partial += 1
                return PipelineResult(pr_number=0, final_markdown="Partial Recovery Audit", help_wanted=False, ok=True)

            comment_phase = {"allow_success": False, "pr_created": False}
            rest_log: list[tuple[str, str]] = []
            push_calls = 0
            real_run_git = run_git

            def _fake_git(args, **kwargs):  # noqa: ANN001
                nonlocal push_calls
                if args and args[0] == "push":
                    push_calls += 1
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, **kwargs)

            def _partial_rest(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                rest_log.append((method, path))
                if method == "GET" and "/pulls?state=all" in path:
                    if comment_phase["pr_created"]:
                        # PR #77 is now visible in GitHub! Must resume comment instead of skipping!
                        return 200, json.dumps(
                            [
                                {
                                    "number": 77,
                                    "html_url": "https://github.com/example-org/example-repo/pull/77",
                                    "head": {"ref": f"mirror/pr-{c2[:12]}", "user": {"login": "example-user"}},
                                    "body": f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c2}",
                                }
                            ]
                        )
                    return 200, "[]"
                if method == "GET" and "/issues/77/comments" in path:
                    return 200, "[]"
                if method == "POST" and path == "/repos/example-org/example-repo/pulls":
                    comment_phase["pr_created"] = True
                    return 201, json.dumps({"number": 77, "html_url": "https://github.com/example-org/example-repo/pull/77"})
                if method == "POST" and path == "/repos/example-org/example-repo/issues/77/comments":
                    if not comment_phase["allow_success"]:
                        raise GitHubClientError("GitHub HTTP 502: bad gateway")
                    return 201, json.dumps({"id": 9001})
                return 200, "{}"

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c2, c1)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_fake_git),
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_partial_rest),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_p1 = run_direct_sync_cycle(cfg, pipeline_runner=_partial_pipeline)
                comment_phase["allow_success"] = True
                ok_p2 = run_direct_sync_cycle(cfg, pipeline_runner=_partial_pipeline)

            self.assertFalse(ok_p1)
            self.assertTrue(ok_p2)
            self.assertEqual(ai_calls_partial, 1)
            self.assertEqual(push_calls, 1)
            self.assertEqual(rest_log.count(("POST", "/repos/example-org/example-repo/pulls")), 1)
            self.assertEqual(rest_log.count(("POST", "/repos/example-org/example-repo/issues/77/comments")), 4)
            self.assertFalse(_pending_upstream_cache_path(cfg.repository.work_dir, c2).exists())
            self.assertEqual(load_direct_sync_state(state_file_path(cfg.repository.work_dir))["last_seen_sha"], c2)

    def test_pending_audit_cache_reuses_target_pr_review_and_prunes_expired_corrupt_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"doc/i2p.md": "v1\n"}, "Base")
            run_git(["update-ref", "refs/remotes/upstream/master", c0], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8")
                + '\nreview_target_prs = true\ntrusted_authors = ["trusted_dev"]\nmax_reviews_per_day = 1\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            head_sha = "f" * 40
            target_prs = [
                {
                    "number": 11,
                    "state": "open",
                    "draft": False,
                    "title": "doc: update i2p",
                    "html_url": "https://github.com/example-org/example-repo/pull/11",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "i2p", "sha": head_sha, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "Rationale",
                }
            ]

            ai_calls = 0
            checkout_calls = 0

            def _fake_checkout(*a, **k):  # noqa: ANN001
                nonlocal checkout_calls
                checkout_calls += 1
                return k["base_sha"], k["head_sha"]

            def _fake_pipeline(*a, **k):  # noqa: ANN001
                nonlocal ai_calls
                ai_calls += 1
                return PipelineResult(pr_number=11, final_markdown="Cached Target Review\nTriage: routine", ok=True)

            # Cycle 1: AI runs once, post fails -> cached under pr_11_<head_sha>.json, daily_count=1/1
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=_fake_checkout),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels",
                    side_effect=GitHubClientError("502"),
                ),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok1 = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)

            self.assertFalse(ok1)
            self.assertEqual(ai_calls, 1)
            self.assertEqual(checkout_calls, 1)
            pr_cache = _pending_target_pr_cache_path(cfg.repository.work_dir, 11, head_sha)
            self.assertTrue(pr_cache.is_file())
            self.assertEqual(load_direct_sync_state(state_file_path(cfg.repository.work_dir))["daily_reviews"]["count"], 1)

            # Cycle 2: even at daily_count == 1/1, cached target PR posts with 0 new AI calls & 0 checkout calls!
            posted_md: list[str] = []

            def _ok_post(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                posted_md.append(kwargs["audit_markdown"])
                return 7777

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=_fake_checkout),
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", side_effect=_ok_post),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok2 = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok2)
            self.assertEqual(ai_calls, 1)
            self.assertEqual(checkout_calls, 1)
            self.assertEqual(posted_md, ["Cached Target Review\nTriage: routine"])
            self.assertFalse(pr_cache.exists())
            st_after = load_direct_sync_state(state_file_path(cfg.repository.work_dir))
            self.assertEqual(st_after["daily_reviews"]["count"], 1)
            self.assertEqual(
                st_after["pr_reviews"]["11"],
                {"count": 1, "last_head_sha": head_sha, "last_comment_id": 7777},
            )

            # Expiry & corruption pruning
            now = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
            old_path = _pending_upstream_cache_path(cfg.repository.work_dir, "1" * 40)
            fresh_path = _pending_upstream_cache_path(cfg.repository.work_dir, "2" * 40)
            corrupt_path = pending_audits_dir(cfg.repository.work_dir) / "corrupt.json"
            _save_pending_audit(
                old_path,
                {
                    "target_repo": "example-org/example-repo",
                    "pr_number": 0,
                    "base_sha": c0,
                    "head_sha": "1" * 40,
                    "final_markdown": "Old",
                    "help_wanted": False,
                    "degraded": False,
                    "created_at": "2026-11-20T00:00:00Z",
                },
            )
            _save_pending_audit(
                fresh_path,
                {
                    "target_repo": "example-org/example-repo",
                    "pr_number": 0,
                    "base_sha": c0,
                    "head_sha": "2" * 40,
                    "final_markdown": "Fresh",
                    "help_wanted": False,
                    "degraded": False,
                    "created_at": "2026-12-03T10:00:00Z",
                },
            )
            corrupt_path.write_text("{not json", encoding="utf-8")

            removed = _prune_expired_pending_audits(cfg.repository.work_dir, now_utc=now)
            self.assertEqual(removed, 2)
            self.assertFalse(old_path.exists())
            self.assertFalse(corrupt_path.exists())
            self.assertTrue(fresh_path.is_file())
            # Mismatched repo returns None without crashing
            self.assertIsNone(
                _load_pending_audit(
                    fresh_path,
                    expected_target_repo="other/repo",
                    expected_head_sha="2" * 40,
                    now_utc=now,
                )
            )
            self.assertIsNotNone(
                _load_pending_audit(
                    fresh_path,
                    expected_target_repo="example-org/example-repo",
                    expected_head_sha="2" * 40,
                    expected_base_sha=c0,
                    now_utc=now,
                )
            )

    def test_fetch_pr_ci_status_non_blocking_formatting_and_error_degradation(self) -> None:
        head_sha = "a" * 40
        client = GitHubClient("example-org/example-repo", token_env="GH_TOKEN")

        # 1. Failed + passed + pending check-runs rendered concisely within max_bytes
        payload_mixed = {
            "total_count": 3,
            "check_runs": [
                {
                    "name": "ci / lint",
                    "status": "completed",
                    "conclusion": "failure",
                    "output": {"title": "Format check failed", "summary": "Line 42 trailing whitespace"},
                },
                {"name": "ci / unit", "status": "completed", "conclusion": "success", "output": {}},
                {"name": "ci / fuzz", "status": "in_progress", "conclusion": None, "output": {}},
            ],
        }
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(200, json.dumps(payload_mixed))) as m_req:
            ci_text = _fetch_pr_ci_status("ghp_tok_secret", "example-org/example-repo", head_sha, rest_client=client)
        self.assertIn("1 failed, 1 passed, 1 pending", ci_text)
        self.assertIn("**ci / lint** (`failure`)", ci_text)
        self.assertIn("Format check failed", ci_text)
        self.assertEqual(m_req.call_args.kwargs["retry"], False)
        self.assertEqual(m_req.call_args.kwargs["accept_statuses"], (403, 404, 422))

        # 2. All passed / pending returns one-line summary
        payload_pending = {
            "total_count": 2,
            "check_runs": [
                {"name": "ci / lint", "status": "completed", "conclusion": "success", "output": {}},
                {"name": "ci / unit", "status": "queued", "conclusion": None, "output": {}},
            ],
        }
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(200, json.dumps(payload_pending))):
            ci_pending = _fetch_pr_ci_status("ghp_tok", "example-org/example-repo", head_sha, rest_client=client)
        self.assertIn("1 passed, 1 pending, 0 failed", ci_pending)

        # 3. Empty check_runs or 403/404 or exception degrades to "" without blocking
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(200, json.dumps({"total_count": 0, "check_runs": []}))):
            self.assertEqual(_fetch_pr_ci_status("ghp_tok", "example-org/example-repo", head_sha, rest_client=client), "")
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(403, "{}")):
            self.assertEqual(_fetch_pr_ci_status("ghp_tok", "example-org/example-repo", head_sha, rest_client=client), "")
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(GitHubClient, "_rest_request", side_effect=GitHubClientError("503 ghp_tok_secret")),
            mock.patch("sys.stderr", stderr_buf),
        ):
            self.assertEqual(
                _fetch_pr_ci_status("ghp_tok_secret", "example-org/example-repo", head_sha, rest_client=client),
                "",
            )
        self.assertNotIn("ghp_tok_secret", stderr_buf.getvalue())

        # 4. Byte cap truncation never breaks UTF-8
        huge_summary = "é" * 5000
        payload_huge = {
            "total_count": 1,
            "check_runs": [
                {
                    "name": "ci / huge",
                    "status": "completed",
                    "conclusion": "timed_out",
                    "output": {"title": "Timed out", "summary": huge_summary},
                }
            ],
        }
        with mock.patch.object(GitHubClient, "_rest_request", return_value=(200, json.dumps(payload_huge))):
            capped = _fetch_pr_ci_status("ghp_tok", "example-org/example-repo", head_sha, rest_client=client, max_bytes=200)
        self.assertLessEqual(len(capped.encode("utf-8")), 200)

    def test_direct_sync_forwards_ci_status_test_prompts_and_repo_urls_compatibly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clone_dir = root / "clone"
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/a.cpp": "int a = 1;\n"}, "Base")
            c_up = _commit(clone_dir, {"src/a.cpp": "int a = 2;\n"}, "Merge bitcoin/bitcoin#38001: Update a")
            run_git(["update-ref", "refs/remotes/upstream/master", c_up], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg_path.write_text(
                cfg_path.read_text(encoding="utf-8") + '\nreview_target_prs = true\ntrusted_authors = ["trusted_dev"]\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)

            # _call_pipeline_runner filters unsupported kwargs on legacy runners
            def _legacy_runner(cfg_arg, pr_arg, *, sync_clone=True):  # noqa: ANN001
                return PipelineResult(pr_number=pr_arg.number, final_markdown="legacy", ok=True)

            pr_dummy = mock.Mock(number=1)
            self.assertEqual(
                _call_pipeline_runner(
                    _legacy_runner,
                    cfg,
                    pr_dummy,
                    sync_clone=False,
                    ci_status="x",
                    test_system_prompt="y",
                    repo_url="z",
                ).final_markdown,
                "legacy",
            )

            sha_pr = "9" * 40
            target_prs = [
                {
                    "number": 50,
                    "state": "open",
                    "draft": False,
                    "title": "PR #50",
                    "html_url": "https://github.com/example-org/example-repo/pull/50",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "feat50", "sha": sha_pr, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                }
            ]
            captured_calls: list[dict[str, object]] = []

            def _capturing_pipeline(
                cfg_arg,
                pr_arg,
                *,
                sync_clone=True,
                system_prompt="",
                synthesizer_prompt="",
                ci_status="",
                test_system_prompt="",
                repo_url="",
            ):  # noqa: ANN001
                captured_calls.append(
                    {
                        "pr_number": pr_arg.number,
                        "ci_status": ci_status,
                        "test_system_prompt": test_system_prompt,
                        "repo_url": repo_url,
                    }
                )
                return PipelineResult(pr_number=pr_arg.number, final_markdown="OK\nTriage: routine", ok=True)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._publish_branch_and_pr",
                    return_value="https://github.com/example-org/example-repo/pull/99",
                ),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._checkout_target_pr_for_review",
                    side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"]),
                ),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._fetch_pr_ci_status",
                    return_value="CI check-runs: 1 failed",
                ) as mock_ci,
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels"),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_capturing_pipeline)

            self.assertTrue(ok)
            mock_ci.assert_called_once()
            self.assertEqual(len(captured_calls), 2)
            self.assertEqual(
                captured_calls[0],
                {
                    "pr_number": 0,
                    "ci_status": "",
                    "test_system_prompt": TEST_HARNESS_SYSTEM_PROMPT,
                    "repo_url": "https://github.com/bitcoin/bitcoin.git",
                },
            )
            self.assertEqual(
                captured_calls[1],
                {
                    "pr_number": 50,
                    "ci_status": "CI check-runs: 1 failed",
                    "test_system_prompt": PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT,
                    "repo_url": "https://github.com/example-org/example-repo.git",
                },
            )

    def test_blank_help_wanted_label_is_not_attached_on_upstream_or_target_prs(self) -> None:
        from dataclasses import replace as dc_replace
        from bitcoin_review_bot.direct_sync import (
            _post_target_pr_review_and_labels,
            _post_upstream_pr_comment_and_labels,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-fork.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
            )
            assert cfg.direct_sync is not None

            calls: list[tuple[str, str, Any]] = []

            class _FakeClient:
                def _rest_request(self, method: str, path: str, token: str, payload: Any = None, retry: bool = False):
                    calls.append((method, path, payload))
                    return (200, '{"id": 999}')

            fake_client: Any = _FakeClient()
            _post_upstream_pr_comment_and_labels(
                cfg,
                cfg.direct_sync,
                app_token="tok",
                rest_client=fake_client,
                pr_num=11,
                audit_markdown="Audit body\n\nTriage: help-wanted\n",
                help_wanted=True,
                upstream_labels=[],
            )
            _post_target_pr_review_and_labels(
                cfg,
                cfg.direct_sync,
                app_token="tok",
                rest_client=fake_client,
                pr_number=22,
                audit_markdown="Review body\n\nTriage: help-wanted\n",
                help_wanted=True,
                remove_queue_label=False,
                head_sha="a" * 40,
            )

            label_calls = [c for c in calls if "/labels" in c[1]]
            self.assertEqual(label_calls, [])
            self.assertEqual(len(calls), 2)

    def test_direction1_conflict_auto_resolve_draft_pr_and_auto_dropper_lifecycle(self) -> None:
        from dataclasses import replace as dc_replace
        from bitcoin_review_bot.backends.base import ReviewerBackend
        from bitcoin_review_bot.models import StageRequest, StageResult, TokenUsage

        class _FakeResolver(ReviewerBackend):
            def __init__(self, body: str, *, fail_if_called: bool = False) -> None:
                self._body = body
                self._fail_if_called = fail_if_called
                self.calls = 0

            @property
            def name(self) -> str:
                return "agy_cli"

            @property
            def model(self) -> str:
                return "fake-resolver"

            def run_stage(self, req: StageRequest) -> StageResult:
                if self._fail_if_called:
                    raise AssertionError("Conflict resolver should NOT be called during clean auto-drop!")
                self.calls += 1
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake-resolver",
                    body=self._body,
                    usage=TokenUsage(prompt=50, completion=20, total=70),
                    elapsed_s=0.5,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            base_fuzz = "void Run() {\n    OldCore();\n    End();\n}\n"
            c0 = _init_repo(clone_dir, {"src/test/fuzz/fuzz.cpp": base_fuzz, "doc/unrelated.md": "v0\n"}, "base")

            # Unrelated commit on target master (used in Cycle 2)
            run_git(["checkout", "-b", "target_unrelated", c0], cwd=clone_dir)
            c_target_unrelated = _commit(clone_dir, {"doc/unrelated.md": "v1\n"}, "unrelated master merge")

            # Upstream prerequisite #A merged into upstream master (not in c0)
            run_git(["checkout", "master"], cwd=clone_dir)
            fuzz_a = "void Run() {\n    OldCore();\n#ifdef FUZZ_MSAN\n    Msan();\n#endif\n    End();\n}\n"
            c_prereq = _commit(clone_dir, {"src/test/fuzz/fuzz.cpp": fuzz_a}, "Merge #35911: msan")

            # Upstream PR #B on top of c_prereq (conflicts against c0)
            run_git(["checkout", "-b", "pr_b", c_prereq], cwd=clone_dir)
            fuzz_b = "void Run() {\n    NewCore();\n#ifdef FUZZ_MSAN\n    Msan();\n#endif\n    End();\n}\n"
            _commit(clone_dir, {"src/test/fuzz/fuzz.cpp": fuzz_b}, "Use NewCore in fuzz")
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(["merge", "--no-ff", "pr_b", "-m", "Merge bitcoin/bitcoin#37001: Use NewCore"], cwd=clone_dir)
            c_merge = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            run_git(["update-ref", "refs/remotes/upstream/master", c_merge], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                pipeline=dc_replace(base_cfg.pipeline, conflict_resolver="agy_cli"),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )

            # Seed state so c_prereq is already synced; c_merge is the new incoming merge
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(st_path, {"last_seen_sha": c_prereq})

            rest_calls: list[tuple[str, str, Any]] = []
            push_calls: list[list[str]] = []
            pipeline_calls: list[dict[str, Any]] = []
            pr_state: dict[str, Any] = {
                "number": 77,
                "node_id": "PR_kwDO_Draft77",
                "state": "open",
                "draft": True,
                "title": "Use NewCore",
                "html_url": "https://github.com/example-org/example-repo/pull/77",
                "head": {"sha": ""},
            }
            comments_by_id: dict[int, dict[str, Any]] = {}
            next_cid = [1001]

            def _fake_rest(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                rest_calls.append((method, path, payload))
                if method == "POST" and path.endswith("/pulls"):
                    return (
                        201,
                        json.dumps(
                            {
                                "number": 77,
                                "html_url": pr_state["html_url"],
                                "node_id": pr_state["node_id"],
                                "draft": bool((payload or {}).get("draft")),
                            }
                        ),
                    )
                if method == "POST" and path.endswith("/issues/77/comments"):
                    cid = next_cid[0]
                    next_cid[0] += 1
                    obj = {
                        "id": cid,
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/77",
                        "body": (payload or {}).get("body", ""),
                        "user": {"id": 555, "type": "Bot", "login": "audit-bot[bot]"},
                    }
                    comments_by_id[cid] = obj
                    return (201, json.dumps(obj))
                if method == "GET" and path.endswith("/pulls/77"):
                    return (200, json.dumps(pr_state))
                if method == "GET" and "/issues/comments/" in path:
                    cid = int(path.rsplit("/", 1)[-1])
                    if cid in comments_by_id:
                        return (200, json.dumps(comments_by_id[cid]))
                    return (404, "{}")
                if method == "PATCH" and "/issues/comments/" in path:
                    cid = int(path.rsplit("/", 1)[-1])
                    if cid in comments_by_id and isinstance(payload, dict):
                        comments_by_id[cid]["body"] = payload.get("body", "")
                    return (200, json.dumps(comments_by_id.get(cid, {})))
                if method == "POST" and path == "/graphql":
                    pr_state["draft"] = False
                    return (200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"id": pr_state["node_id"], "isDraft": False}}}}))
                return (200, "[]")

            real_run_git = run_git

            def _patched_run_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    push_calls.append(list(args))
                    # Record pushed SHA into fake GitHub PR head
                    refspec = args[-1]
                    pushed_sha = refspec.split(":", 1)[0]
                    pr_state["head"]["sha"] = pushed_sha
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            def _capturing_pipeline(
                cfg_arg,
                pr_arg,
                *,
                sync_clone=True,
                conflict_resolution="",
                worker_base_sha="",
                worker_head_sha="",
                **kwargs,
            ):  # noqa: ANN001
                pipeline_calls.append(
                    {
                        "pr_number": pr_arg.number,
                        "base_sha": pr_arg.base_sha,
                        "head_sha": pr_arg.head_sha,
                        "conflict_resolution": conflict_resolution,
                        "worker_base_sha": worker_base_sha,
                        "worker_head_sha": worker_head_sha,
                        "worker_patch_text": kwargs.get("worker_patch_text", ""),
                        "worker_fallback_base_sha": kwargs.get("worker_fallback_base_sha", ""),
                        "worker_fallback_head_sha": kwargs.get("worker_fallback_head_sha", ""),
                    }
                )
                return PipelineResult(pr_number=pr_arg.number, final_markdown="Audit looks good.\nTriage: routine", ok=True)

            resolver_json = json.dumps(
                {
                    "abort": False,
                    "reason": "",
                    "resolutions": [
                        {
                            "id": "hunk_0",
                            "replacement": "    NewCore();\n",
                            "rationale": "Applied NewCore() without unmerged FUZZ_MSAN block.",
                        }
                    ],
                }
            )
            fake_resolver = _FakeResolver(resolver_json)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok1 = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capturing_pipeline,
                    resolver_backend_override=fake_resolver,
                )

            self.assertTrue(ok1)
            self.assertEqual(fake_resolver.calls, 1)
            self.assertEqual(len(pipeline_calls), 1)
            self.assertEqual(pipeline_calls[0]["base_sha"], c0)
            self.assertEqual(pipeline_calls[0]["worker_base_sha"], c0)
            self.assertEqual(pipeline_calls[0]["worker_head_sha"], c0)
            self.assertTrue(bool(pipeline_calls[0].get("worker_patch_text")))
            self.assertEqual(pipeline_calls[0]["worker_fallback_base_sha"], c_prereq)
            self.assertEqual(pipeline_calls[0]["worker_fallback_head_sha"], c_merge)
            self.assertIn("src/test/fuzz/fuzz.cpp", pipeline_calls[0]["conflict_resolution"])

            pr_create_calls = [p for m, path, p in rest_calls if m == "POST" and path.endswith("/pulls")]
            self.assertEqual(len(pr_create_calls), 1)
            self.assertTrue(pr_create_calls[0]["draft"])
            self.assertIn("Conflict Resolution Delta (git range-diff vs upstream)", pr_create_calls[0]["body"])
            # No extra conflict label attached
            label_posts = [p for m, path, p in rest_calls if m == "POST" and "/labels" in path]
            self.assertEqual(label_posts, [])

            st1 = load_direct_sync_state(st_path)
            self.assertIn("77", st1["auto_resolved_prs"])
            entry77 = st1["auto_resolved_prs"]["77"]
            self.assertEqual(entry77["conflict_files"], ["src/test/fuzz/fuzz.cpp"])
            self.assertEqual(entry77["last_comment_id"], 1001)
            self.assertEqual(entry77["bot_pushed_sha"], pr_state["head"]["sha"])

            # Cycle 2: target_base advances with UNRELATED commit -> Draft PR #77 untouched
            rest_calls.clear()
            push_calls.clear()
            pipeline_calls.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c_target_unrelated)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok2 = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capturing_pipeline,
                    resolver_backend_override=_FakeResolver("", fail_if_called=True),
                )

            self.assertTrue(ok2)
            self.assertEqual(push_calls, [])
            self.assertEqual(pipeline_calls, [])
            self.assertTrue(pr_state["draft"])
            self.assertIn("77", load_direct_sync_state(st_path)["auto_resolved_prs"])

            # Cycle 3: prerequisite #A merges into target_base (c_prereq) -> auto-dropper fires!
            rest_calls.clear()
            push_calls.clear()
            pipeline_calls.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok3 = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capturing_pipeline,
                    resolver_backend_override=_FakeResolver("", fail_if_called=True),
                )

            self.assertTrue(ok3)
            # Fresh audit ran cleanly with empty conflict_resolution
            self.assertEqual(len(pipeline_calls), 1)
            self.assertEqual(pipeline_calls[0]["pr_number"], 77)
            self.assertEqual(pipeline_calls[0]["base_sha"], c_prereq)
            self.assertEqual(pipeline_calls[0]["conflict_resolution"], "")
            self.assertEqual(pipeline_calls[0]["worker_base_sha"], c_prereq)
            self.assertEqual(pipeline_calls[0]["worker_head_sha"], c_prereq)
            self.assertTrue(bool(pipeline_calls[0].get("worker_patch_text")))
            self.assertEqual(pipeline_calls[0]["worker_fallback_base_sha"], c_prereq)
            self.assertEqual(pipeline_calls[0]["worker_fallback_head_sha"], c_merge)
            # Force-pushed clean commits
            self.assertEqual(len(push_calls), 1)
            self.assertIn("--force", push_calls[0])
            # Posted drop banner comment AND collapsed prior comment 1001 AND promoted Draft -> Ready
            self.assertIn("Auto-resolved conflict dropped:", comments_by_id[1002]["body"])
            self.assertIn("<details>", comments_by_id[1001]["body"])
            gql_calls = [p for m, path, p in rest_calls if m == "POST" and path == "/graphql"]
            self.assertEqual(len(gql_calls), 1)
            self.assertIn("markPullRequestReadyForReview", gql_calls[0]["query"])
            self.assertEqual(gql_calls[0]["variables"]["id"], "PR_kwDO_Draft77")
            self.assertFalse(pr_state["draft"])
            # Removed from auto_resolved_prs tracker
            self.assertNotIn("77", load_direct_sync_state(st_path)["auto_resolved_prs"])

    def test_auto_dropper_backs_off_on_manual_push_and_prunes_closed_prs(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "v0\n"}, "base")
            c1 = _commit(clone_dir, {"src/a.cpp": "v1\n"}, "master advance")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                pipeline=dc_replace(base_cfg.pipeline, conflict_resolver="agy_cli"),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )

            bot_sha = "a" * 40
            human_sha = "b" * 40
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c1,
                    "last_target_base_sha": c0,
                    "auto_resolved_prs": {
                        "88": {
                            "upstream_base_sha": c0,
                            "upstream_head_sha": c1,
                            "mirror_branch": "mirror/pr-88",
                            "bot_pushed_sha": bot_sha,
                            "conflict_files": ["src/a.cpp"],
                            "last_comment_id": 2001,
                            "pr_title": "Human edited PR",
                        },
                        "89": {
                            "upstream_base_sha": c0,
                            "upstream_head_sha": c1,
                            "mirror_branch": "mirror/pr-89",
                            "bot_pushed_sha": bot_sha,
                            "conflict_files": ["src/a.cpp"],
                            "last_comment_id": 2002,
                            "pr_title": "Merged Draft PR",
                        },
                    },
                },
            )

            def _fake_rest(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                if method == "GET" and path.endswith("/pulls/88"):
                    return (200, json.dumps({"number": 88, "state": "open", "draft": True, "head": {"sha": human_sha}}))
                if method == "GET" and path.endswith("/pulls/89"):
                    return (200, json.dumps({"number": 89, "state": "closed", "draft": False, "head": {"sha": bot_sha}}))
                return (200, "[]")

            pipeline_called = []
            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c1)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=lambda *a, **k: (pipeline_called.append(1), PipelineResult(pr_number=0, ok=True))[1],
                )

            self.assertTrue(ok)
            self.assertEqual(pipeline_called, [])
            final_state = load_direct_sync_state(st_path)
            self.assertEqual(final_state["auto_resolved_prs"], {})
            self.assertEqual(final_state["last_target_base_sha"], c1)

    def test_pending_conflicts_auto_retry_and_rolling_tracking_issue_lifecycle(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(
                clone_dir,
                {"src/validation.cpp": "int Check() {\n    return 1;\n}\n", "doc/other.md": "v0\n"},
                "base",
            )
            # Unrelated target master advance (Cycle 2)
            run_git(["checkout", "-b", "target_unrelated", c0], cwd=clone_dir)
            c_unrelated = _commit(clone_dir, {"doc/other.md": "v1\n"}, "unrelated master commit")

            # Upstream prerequisite on protected path src/validation.cpp
            run_git(["checkout", "master"], cwd=clone_dir)
            c_prereq = _commit(
                clone_dir,
                {"src/validation.cpp": "int Check() {\n    int guard = 1;\n    return 1;\n}\n"},
                "Merge bitcoin/bitcoin#36000: add guard",
            )
            # Incoming upstream merge on top of c_prereq (conflicts with c0 on protected src/validation.cpp)
            run_git(["checkout", "-b", "pr_val", c_prereq], cwd=clone_dir)
            _commit(
                clone_dir,
                {"src/validation.cpp": "int Check() {\n    int guard = 1;\n    return 2;\n}\n"},
                "Return 2 in Check()",
            )
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(
                ["merge", "--no-ff", "pr_val", "-m", "Merge bitcoin/bitcoin#37010: Return 2 in Check()"],
                cwd=clone_dir,
            )
            c_merge = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            run_git(["update-ref", "refs/remotes/upstream/master", c_merge], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                pipeline=dc_replace(base_cfg.pipeline, conflict_resolver="agy_cli"),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )

            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(st_path, {"last_seen_sha": c_prereq, "last_target_base_sha": c0})

            issues_store: dict[int, dict[str, Any]] = {}
            issue_ops: list[tuple[str, str, Any]] = []
            pr_creates: list[dict[str, Any]] = []
            pipeline_calls: list[dict[str, Any]] = []

            def _fake_rest(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                if "/issues" in path and "/comments" not in path and "/labels" not in path:
                    issue_ops.append((method, path, payload))
                    if method == "GET":
                        return (200, json.dumps(list(issues_store.values())))
                    if method == "POST" and path.endswith("/issues"):
                        num = 301 + len(issues_store)
                        obj = {
                            "number": num,
                            "title": (payload or {}).get("title", ""),
                            "body": (payload or {}).get("body", ""),
                            "state": "open",
                            "user": {"id": 555, "type": "Bot"},
                        }
                        issues_store[num] = obj
                        return (201, json.dumps(obj))
                    if method == "PATCH":
                        num = int(path.rsplit("/", 1)[-1])
                        if num in issues_store and isinstance(payload, dict):
                            issues_store[num].update(payload)
                            return (200, json.dumps(issues_store[num]))
                        return (404, "{}")
                if method == "POST" and path.endswith("/pulls"):
                    pr_creates.append(dict(payload or {}))
                    return (
                        201,
                        json.dumps({"number": 90, "html_url": "https://github.com/example-org/example-repo/pull/90"}),
                    )
                if method == "POST" and "/comments" in path:
                    return (201, json.dumps({"id": 4001, "user": {"id": 555, "type": "Bot"}}))
                return (200, "[]")

            real_run_git = run_git

            def _patched_run_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            def _capturing_pipeline(cfg_arg, pr_arg, **kwargs):  # noqa: ANN001
                pipeline_calls.append({"pr": pr_arg, "kwargs": kwargs})
                return PipelineResult(pr_number=pr_arg.number, final_markdown="Clean audit.\nTriage: routine", ok=True)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            # Cycle 1: protected path bailout -> records pending_conflicts & creates rolling tracking issue #301
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok1 = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capturing_pipeline,
                    resolver_backend_override=mock.MagicMock(),
                )

            self.assertTrue(ok1)
            self.assertEqual(pipeline_calls, [])
            st1 = load_direct_sync_state(st_path)
            self.assertIn(c_merge, st1["pending_conflicts"])
            self.assertEqual(st1["pending_conflicts"][c_merge]["conflict_files"], ["src/validation.cpp"])
            self.assertEqual(st1["conflict_tracking_issue_number"], 301)
            self.assertEqual(issues_store[301]["state"], "open")
            self.assertIn("<!-- review-bot-conflict-tracker -->", issues_store[301]["body"])
            self.assertIn("`src/validation.cpp`", issues_store[301]["body"])
            self.assertIn("protected path", issues_store[301]["body"].lower())
            # Must neutralize bitcoin/bitcoin#37010 to avoid upstream cross-reference spam
            self.assertNotIn("bitcoin/bitcoin#37010", issues_store[301]["body"].replace("`bitcoin/bitcoin#37010`", ""))

            # Cycle 2: unrelated master advance -> skips pending conflict, issue #301 stays open
            issue_ops.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c_unrelated)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok2 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_capturing_pipeline)

            self.assertTrue(ok2)
            self.assertEqual(pipeline_calls, [])
            self.assertEqual(issue_ops, [])
            self.assertIn(c_merge, load_direct_sync_state(st_path)["pending_conflicts"])

            # Cycle 3: prerequisite merges into target master (c_prereq) -> auto-retries cleanly, opens PR #90, closes issue #301
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_merge, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok3 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_capturing_pipeline)

            self.assertTrue(ok3)
            self.assertEqual(len(pipeline_calls), 1)
            self.assertEqual(len(pr_creates), 1)
            self.assertFalse(pr_creates[0].get("draft", False))
            st3 = load_direct_sync_state(st_path)
            self.assertEqual(st3["pending_conflicts"], {})
            self.assertNotIn(c_merge, st3["conflicts"])
            self.assertEqual(st3["conflict_tracking_issue_number"], 301)
            self.assertEqual(issues_store[301]["state"], "closed")
            self.assertEqual(len(issues_store), 1)

            # Cycle 4: a brand-new conflict lands later -> re-opens & updates SAME issue #301 (no duplicate #302)
            run_git(["checkout", "master"], cwd=clone_dir)
            c_second = _commit(
                clone_dir,
                {"src/validation.cpp": "int Check() {\n    int guard = 1;\n    return 99;\n}\n"},
                "Merge bitcoin/bitcoin#37099: Second validation conflict",
            )
            run_git(["update-ref", "refs/remotes/upstream/master", c_second], cwd=clone_dir)
            # Revert target_base back to c0 so c_second conflicts on protected src/validation.cpp
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_second, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok4 = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capturing_pipeline,
                    resolver_backend_override=mock.MagicMock(),
                )

            self.assertTrue(ok4)
            self.assertEqual(len(issues_store), 1)
            self.assertEqual(issues_store[301]["state"], "open")
            self.assertIn(c_second[:12], issues_store[301]["body"])

    def test_format_conflict_pr_body_note_groups_by_commit_and_preserves_raw_range_diff(self) -> None:
        from bitcoin_review_bot.conflict_resolver import ConflictResolution
        from bitcoin_review_bot.direct_sync import _format_conflict_pr_body_note

        res = ConflictResolution(
            ok=True,
            resolved_head_sha="c" * 40,
            conflict_files=("src/bitcoind.cpp", "src/test/fuzz/fuzz.cpp"),
            resolved_commits=2,
            total_commits=4,
            used_extra_edits=True,
            range_diff=(
                "1:  a24ca064d4 ! 1:  57c90098e8 refactor\n"
                "-+    // See https://github.com/google/oss-fuzz/pull/16707.\n"
                "```cpp\n"
                "int x = 1;\n"
                "```\n"
            ),
            rationales=(
                "[a24ca064d492] hunk_0: Delete old definition (ref bitcoin/bitcoin#35911).",
                "[a24ca064d492] extra_edit(src/test/fuzz/fuzz.cpp): Drop unmerged FUZZ_MSAN block.",
                "[f02f9415f93a] hunk_0: Keep <any> and add <cstdlib>.",
            ),
        )
        note = _format_conflict_pr_body_note(
            res,
            target_repo="example-org/example-repo",
            target_base="master",
            target_base_sha="d" * 40,
        )
        self.assertIn("2 of 4 commits auto-resolved", note)
        self.assertIn("scoped AI conflict resolution", note)
        # Grouped by commit SHA with neutralized prose refs
        self.assertIn("- **`a24ca064d492`**\n  - hunk_0: Delete old definition (ref `bitcoin/bitcoin#35911`).", note)
        self.assertIn("  - extra_edit(src/test/fuzz/fuzz.cpp): Drop unmerged FUZZ_MSAN block.", note)
        self.assertIn("- **`f02f9415f93a`**: hunk_0: Keep <any> and add <cstdlib>.", note)
        # Uses 4-backtick fence because range_diff contains triple backticks, and does NOT inject backticks inside diff
        self.assertIn("````diff\n", note)
        self.assertIn("-+    // See https://github.com/google/oss-fuzz/pull/16707.\n", note)
        self.assertNotIn("`https://github.com/google/oss-fuzz/pull/16707`", note)

    def test_p1_p2_vs_p3_dynamic_trust_gate_and_draft_compile_gate_retry_and_bailout(self) -> None:
        from dataclasses import replace as dc_replace
        from bitcoin_review_bot.backends.base import ReviewerBackend
        from bitcoin_review_bot.models import StageRequest, StageResult, TokenUsage

        class _SequencedResolver(ReviewerBackend):
            def __init__(self, responses: list[str]) -> None:
                self._responses = list(responses)
                self.requests: list[StageRequest] = []

            @property
            def name(self) -> str:
                return "agy_cli"

            @property
            def model(self) -> str:
                return "fake-resolver"

            def run_stage(self, req: StageRequest) -> StageResult:
                self.requests.append(req)
                body = self._responses.pop(0)
                return StageResult(
                    stage_name=req.stage_name,
                    backend_name="agy_cli",
                    model="fake-resolver",
                    body=body,
                    usage=TokenUsage(prompt=10, completion=10, total=20),
                    elapsed_s=0.1,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() {\n    return 0;\n}\n"}, "base")
            c_prereq = _commit(clone_dir, {"src/a.cpp": "int f() {\n    int guard = 1;\n    return 0;\n}\n"}, "prereq")
            run_git(["checkout", "-b", "pr_c", c_prereq], cwd=clone_dir)
            _commit(clone_dir, {"src/a.cpp": "int f() {\n    int guard = 1;\n    return 2;\n}\n"}, "feat")
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(["merge", "--no-ff", "pr_c", "-m", "Merge bitcoin/bitcoin#38001: feat"], cwd=clone_dir)
            c_conflict = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            c_clean = _commit(clone_dir, {"doc/readme.md": "hello\n"}, "Merge bitcoin/bitcoin#38002: docs")
            run_git(["update-ref", "refs/remotes/upstream/master", c_clean], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                pipeline=dc_replace(base_cfg.pipeline, conflict_resolver="agy_cli"),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=True,
                    trusted_authors=("trusted_dev",),
                    cleanup_fork_branches=False,
                ),
                audit_worker=AuditWorkerConfig(url="http://127.0.0.1:8787", dynamic_enabled=True),
            )

            # --- Part A: Draft PR Compile Gate: fail compile -> 1 bounded retry -> pass -> returns (res, dyn_res) ---
            class _SpyWorker:
                def __init__(self, outcomes: list[DynamicVerificationResult]) -> None:
                    self._outcomes = list(outcomes)
                    self.calls: list[dict[str, object]] = []

                def run_dynamic_job(self, repo_url: str, base_sha: str, head_sha: str, **kwargs):  # noqa: ANN001
                    self.calls.append({"repo_url": repo_url, "base_sha": base_sha, "head_sha": head_sha, **kwargs})
                    return self._outcomes.pop(0)

            bad_json = json.dumps({"abort": False, "resolutions": [{"id": "hunk_0", "replacement": "    return undeclared_var;\n"}]})
            good_json = json.dumps({"abort": False, "resolutions": [{"id": "hunk_0", "replacement": "    return 2;\n"}]})
            spy_w1 = _SpyWorker(
                [
                    DynamicVerificationResult(
                        ok=True,
                        ran=True,
                        all_passed=False,
                        build_ok=False,
                        compile_error="error: use of undeclared identifier 'undeclared_var'",
                    ),
                    DynamicVerificationResult(
                        ok=True,
                        ran=True,
                        all_passed=True,
                        build_ok=True,
                        markdown="Draft compile + tests PASS",
                        summary_line="ctest 10/10 in 12.0s",
                    ),
                ]
            )
            resolver1 = _SequencedResolver([bad_json, good_json])
            with mock.patch("sys.stdout", io.StringIO()):
                res1, dyn1 = _resolve_and_compile_check(
                    cfg,
                    cfg.direct_sync,
                    base_sha=c_prereq,
                    head_sha=c_conflict,
                    target_base_sha=c0,
                    resolver_backend=resolver1,
                    worker_client=spy_w1,  # type: ignore[arg-type]
                )
            self.assertTrue(res1.ok)
            self.assertIsNotNone(dyn1)
            assert dyn1 is not None
            self.assertTrue(dyn1.build_ok)
            self.assertEqual(len(spy_w1.calls), 2)
            self.assertEqual(spy_w1.calls[0]["repo_url"], "https://github.com/example-org/example-repo.git")
            self.assertEqual(spy_w1.calls[0]["base_sha"], c0)
            self.assertEqual(spy_w1.calls[0]["head_sha"], c0)
            self.assertIn("draft_compile_check", spy_w1.calls[0]["suites"])  # type: ignore[operator]
            self.assertIn("ctest_all", spy_w1.calls[0]["suites"])  # type: ignore[operator]
            self.assertNotIn("nowallet_compile", spy_w1.calls[0]["suites"])  # type: ignore[operator]
            self.assertNotIn("gcc_compile", spy_w1.calls[0]["suites"])  # type: ignore[operator]
            self.assertEqual(len(resolver1.requests), 2)
            self.assertNotIn("<compile_error>", resolver1.requests[0].user_content)
            self.assertIn("<compile_error>", resolver1.requests[1].user_content)
            self.assertIn("undeclared_var", resolver1.requests[1].user_content)

            # Explicit dynamic_suites containing compile-matrix suites propagates them cleanly
            cfg_matrix = dc_replace(
                cfg,
                audit_worker=AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    dynamic_enabled=True,
                    dynamic_suites=("draft_compile_check", "ctest_all", "nowallet_compile", "gcc_compile"),
                ),
            )
            spy_matrix = _SpyWorker(
                [
                    DynamicVerificationResult(
                        ok=True,
                        ran=True,
                        all_passed=True,
                        build_ok=True,
                        markdown="Draft compile + matrix PASS",
                        summary_line="ctest 10/10 in 12.0s",
                    ),
                ]
            )
            with mock.patch("sys.stdout", io.StringIO()):
                res_m, dyn_m = _resolve_and_compile_check(
                    cfg_matrix,
                    cfg_matrix.direct_sync,  # type: ignore[arg-type]
                    base_sha=c_prereq,
                    head_sha=c_conflict,
                    target_base_sha=c0,
                    resolver_backend=_SequencedResolver([good_json]),
                    worker_client=spy_matrix,  # type: ignore[arg-type]
                )
            self.assertTrue(res_m.ok)
            self.assertIsNotNone(dyn_m)
            self.assertIn("draft_compile_check", spy_matrix.calls[0]["suites"])  # type: ignore[operator]
            self.assertIn("nowallet_compile", spy_matrix.calls[0]["suites"])  # type: ignore[operator]
            self.assertIn("gcc_compile", spy_matrix.calls[0]["suites"])  # type: ignore[operator]

            # --- Part B: Compile failure after retry #1 -> bails out cleanly (0 audit tokens) ---
            spy_w2 = _SpyWorker(
                [
                    DynamicVerificationResult(ok=True, ran=True, all_passed=False, build_ok=False, compile_error="err1"),
                    DynamicVerificationResult(ok=True, ran=True, all_passed=False, build_ok=False, compile_error="err2"),
                ]
            )
            with mock.patch("sys.stdout", io.StringIO()):
                res2, _ = _resolve_and_compile_check(
                    cfg,
                    cfg.direct_sync,
                    base_sha=c_prereq,
                    head_sha=c_conflict,
                    target_base_sha=c0,
                    resolver_backend=_SequencedResolver([bad_json, bad_json]),
                    worker_client=spy_w2,  # type: ignore[arg-type]
                )
            self.assertFalse(res2.ok)
            self.assertIn("failed compilation after 1 retry", res2.error.lower())
            self.assertEqual(run_git(["status", "--porcelain"], cwd=clone_dir).stdout.strip(), "")

            # --- Part C: Strict > 1 MB patch refusal (never truncates patch) ---
            with mock.patch(
                "bitcoin_review_bot.direct_sync.run_git",
                side_effect=lambda args, **kw: subprocess.CompletedProcess(
                    args,
                    0,
                    "a" * 1_100_000 if ("diff" in args and "--name-only" not in args) else "src/a.cpp\n",
                    "",
                ),
            ):
                spy_w3 = _SpyWorker([])
                res3, dyn3 = _resolve_and_compile_check(
                    cfg,
                    cfg.direct_sync,
                    base_sha=c_prereq,
                    head_sha=c_conflict,
                    target_base_sha=c0,
                    resolver_backend=_SequencedResolver([good_json]),
                    worker_client=spy_w3,  # type: ignore[arg-type]
                )
            self.assertFalse(res3.ok)
            self.assertIsNone(dyn3)
            self.assertIn("1 mb", res3.error.lower())
            self.assertEqual(spy_w3.calls, [])

            # --- Part C2: Nested subsystem /test/ files do not set has_prod_cpp_changes=True ---
            with mock.patch(
                "bitcoin_review_bot.direct_sync.run_git",
                side_effect=lambda args, **kw: subprocess.CompletedProcess(
                    args,
                    0,
                    "diff --git a/src/ipc/test/ipc_tests.cpp b/src/ipc/test/ipc_tests.cpp\n+x\n"
                    if ("diff" in args and "--name-only" not in args)
                    else "src/ipc/test/ipc_tests.cpp\nsrc/kernel/test/chain_tests.cpp\n",
                    "",
                ),
            ):
                spy_w_nested = _SpyWorker(
                    [DynamicVerificationResult(ok=True, ran=True, all_passed=True, build_ok=True)]
                )
                res_nested, dyn_nested = _resolve_and_compile_check(
                    cfg,
                    cfg.direct_sync,
                    base_sha=c_prereq,
                    head_sha=c_conflict,
                    target_base_sha=c0,
                    resolver_backend=_SequencedResolver([good_json]),
                    worker_client=spy_w_nested,  # type: ignore[arg-type]
                )
            self.assertTrue(res_nested.ok)
            self.assertIsNotNone(dyn_nested)
            self.assertEqual(len(spy_w_nested.calls), 1)
            self.assertFalse(spy_w_nested.calls[0]["has_prod_cpp_changes"])

            # --- Part D: Trust Gate across all 4 call sites (P1 upstream + auto-drop + pending vs P2 trusted vs P3 untrusted) ---
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(st_path, {"last_seen_sha": c_conflict})

            target_prs = [
                {
                    "number": 21,
                    "state": "open",
                    "draft": False,
                    "title": "Trusted PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/21",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "t-branch", "sha": "1" * 40, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                {
                    "number": 22,
                    "state": "open",
                    "draft": False,
                    "title": "Untrusted needs-audit PR",
                    "html_url": "https://github.com/example-org/example-repo/pull/22",
                    "user": {"login": "stranger", "type": "User"},
                    "labels": [{"name": "needs-audit"}],
                    "head": {"ref": "u-branch", "sha": "2" * 40, "user": {"login": "stranger"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
            ]

            seen_allow_dynamic: list[tuple[int, object, object]] = []

            def _capture_dyn_pipeline(cfg_arg, pr_arg, **kwargs):  # noqa: ANN001
                seen_allow_dynamic.append(
                    (pr_arg.number, kwargs.get("allow_dynamic"), kwargs.get("dynamic_result_override"))
                )
                return PipelineResult(pr_number=pr_arg.number, final_markdown="OK\nTriage: routine", ok=True)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_clean, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", return_value="https://github.com/o/r/pull/99"),
                mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"])),
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels"),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_cycle = run_direct_sync_cycle(
                    cfg,
                    max_prs=5,
                    pipeline_runner=_capture_dyn_pipeline,
                    worker_client=mock.MagicMock(),
                )

            self.assertTrue(ok_cycle)
            # P1 upstream (pr=0) -> True; P2 trusted (#21) -> True; P3 needs-audit (#22) -> False!
            self.assertEqual(
                [(num, allow) for num, allow, _ in seen_allow_dynamic],
                [(0, True), (21, True), (22, False)],
            )

            # Verify _reconcile_auto_resolved_prs passes allow_dynamic=True
            seen_allow_dynamic.clear()
            auto_state = {
                "auto_resolved_prs": {
                    "77": {
                        "upstream_base_sha": c_prereq,
                        "upstream_head_sha": c_conflict,
                        "mirror_branch": "mirror/pr-77",
                        "bot_pushed_sha": "9" * 40,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "Auto PR",
                    }
                }
            }
            real_run_git = run_git

            def _skip_push_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(args, 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_skip_push_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_prereq,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=mock.MagicMock(
                        _rest_request=mock.MagicMock(
                            return_value=(200, json.dumps({"state": "open", "draft": True, "head": {"sha": "9" * 40}}))
                        )
                    ),
                    state=auto_state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_capture_dyn_pipeline,
                    worker_client=mock.MagicMock(),
                )
            self.assertEqual([(num, allow) for num, allow, _ in seen_allow_dynamic], [(77, True)])

            # Verify _reconcile_pending_conflicts uses _resolve_and_compile_check & passes allow_dynamic=True + dynamic_result_override
            seen_allow_dynamic.clear()
            pending_state = {
                "conflicts": [c_conflict],
                "pending_conflicts": {
                    c_conflict: {
                        "upstream_base_sha": c_prereq,
                        "pr_title": "Pending PR",
                        "conflict_files": ["src/a.cpp"],
                        "reason": "prior bailout",
                        "recorded_at": "2026-12-01T00:00:00Z",
                    }
                },
            }
            dyn_pass = DynamicVerificationResult(ok=True, ran=True, all_passed=True, build_ok=True, summary_line="ok")
            with (
                mock.patch("bitcoin_review_bot.direct_sync._find_existing_target_pr", return_value=""),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", return_value="https://github.com/o/r/pull/88"),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                _reconcile_pending_conflicts(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_prereq,
                    target_base_sha=c0,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=mock.MagicMock(),
                    recent_target_prs=[],
                    fork_owner="example-user",
                    state=pending_state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_capture_dyn_pipeline,
                    resolver_backend_override=_SequencedResolver([good_json]),
                    worker_client=_SpyWorker([dyn_pass]),  # type: ignore[arg-type]
                )
            self.assertEqual(len(seen_allow_dynamic), 1)
            self.assertEqual(seen_allow_dynamic[0][1], True)
            self.assertIs(seen_allow_dynamic[0][2], dyn_pass)

    def test_manual_rereview_queue_runs_p0_collapses_prior_and_never_touches_labels(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _select_target_pr_queue,
            enqueue_manual_rereview,
            load_manual_rereview_queue,
            manual_rereview_queue_path,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_dir = root / "work"
            clone_dir = root / "clone"
            pem_path = root / "app.pem"
            work_dir.mkdir()
            clone_dir.mkdir()
            pem_path.write_text("dummy-pem", encoding="utf-8")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-repo.git",
                pem_path=pem_path,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None

            # 1. Queue deduplication, CLI `queue-rereview`, and persistence
            from bitcoin_review_bot.cli import main as cli_main

            with mock.patch("sys.stdout", io.StringIO()):
                rc = cli_main(["--config", str(cfg_path), "queue-rereview", "67", "--no-dynamic", "--no-collapse-prior"])
            self.assertEqual(rc, 0)
            enqueue_manual_rereview(work_dir, 67, allow_dynamic=True, collapse_prior=True)
            enqueue_manual_rereview(work_dir, 99, allow_dynamic=True, collapse_prior=True)
            queued = load_manual_rereview_queue(work_dir)
            self.assertEqual([q["pr_number"] for q in queued], [67, 99])
            self.assertTrue(queued[0]["allow_dynamic"])
            self.assertTrue(queued[0]["collapse_prior"])

            # 2. Bot-opened PR from our own fork labeled needs-audit routes as Tier 2 (allow_dynamic=True);
            #    an external [bot] PR from an untrusted fork stays Tier 3 (allow_dynamic=False)
            bot_pr_cands = _select_target_pr_queue(
                cfg,
                cfg.direct_sync,
                [
                    {
                        "number": 67,
                        "state": "open",
                        "draft": False,
                        "user": {"login": "review-bot[bot]", "type": "Bot"},
                        "labels": [{"name": "needs-audit"}],
                        "head": {
                            "sha": "a" * 40,
                            "ref": "mirror/pr-1",
                            "repo": {"full_name": cfg.direct_sync.fork_repo},
                        },
                        "base": {"sha": "b" * 40, "ref": "master"},
                        "author_association": "NONE",
                    },
                    {
                        "number": 68,
                        "state": "open",
                        "draft": False,
                        "user": {"login": "evil-external[bot]", "type": "Bot"},
                        "labels": [{"name": "needs-audit"}],
                        "head": {
                            "sha": "c" * 40,
                            "ref": "evil-branch",
                            "repo": {"full_name": "attacker/bitcoin-fork"},
                            "user": {"login": "attacker"},
                        },
                        "base": {"sha": "b" * 40, "ref": "master"},
                        "author_association": "NONE",
                    },
                ],
                {},
            )
            self.assertEqual(len(bot_pr_cands), 2)
            self.assertEqual(bot_pr_cands[0][0], 2)
            self.assertEqual(bot_pr_cands[0][1], "bot-re-audit")
            self.assertEqual(bot_pr_cands[0][2]["number"], 67)
            self.assertEqual(bot_pr_cands[1][0], 3)
            self.assertEqual(bot_pr_cands[1][1], "needs-audit")
            self.assertEqual(bot_pr_cands[1][2]["number"], 68)

            # 3. Full Priority-0 run_direct_sync_cycle execution:
            #    - PR #67 open -> re-reviewed with allow_dynamic=True, collapses prior bot comment, ZERO label requests
            #    - PR #99 closed -> cleanly dropped from queue
            base_sha = "1" * 40
            head_sha = "2" * 40
            rest_calls: list[tuple[str, str, Any]] = []

            def _fake_rest(method: str, path: str, token: str, **kwargs: Any) -> tuple[int, str]:
                rest_calls.append((method, path, kwargs.get("payload")))
                if method == "GET" and path.endswith("/pulls/67"):
                    return (
                        200,
                        json.dumps(
                            {
                                "number": 67,
                                "state": "open",
                                "title": "[Review] Merge upstream PR 35433",
                                "html_url": f"https://github.com/{cfg.direct_sync.target_repo}/pull/67",
                                "body": "PR body",
                                "head": {"sha": head_sha, "ref": "mirror/pr-5f17fe5bb50c"},
                                "base": {"sha": base_sha, "ref": "master"},
                            }
                        ),
                    )
                if method == "GET" and path.endswith("/pulls/99"):
                    return (200, json.dumps({"number": 99, "state": "closed"}))
                if method == "POST" and path.endswith("/issues/67/comments"):
                    return (
                        201,
                        json.dumps({"id": 7777, "user": {"id": 4242, "type": "Bot"}}),
                    )
                if method == "GET" and "/issues/67/comments" in path:
                    return (
                        200,
                        json.dumps(
                            [
                                {
                                    "id": 6666,
                                    "issue_url": f"https://api.github.com/repos/{cfg.direct_sync.target_repo}/issues/67",
                                    "user": {"id": 4242, "type": "Bot"},
                                    "body": "<summary>📊 Token Usage & Review Stats</summary>\nOld review",
                                }
                            ]
                        ),
                    )
                if method == "PATCH" and path.endswith("/issues/comments/6666"):
                    return (200, json.dumps({"id": 6666}))
                if method == "GET" and "/pulls?" in path:
                    return (200, "[]")
                if method == "GET" and "/check-runs" in path:
                    return (200, json.dumps({"check_runs": []}))
                return (200, "{}")

            seen_calls: list[tuple[int, bool]] = []

            def _fake_pipeline(c: Any, pr: Any, **kwargs: Any) -> PipelineResult:
                seen_calls.append((pr.number, bool(kwargs.get("allow_dynamic"))))
                return PipelineResult(
                    pr_number=pr.number,
                    final_markdown="Fresh Phase 3 review body",
                    help_wanted=True,
                    ok=True,
                )

            fake_client = mock.MagicMock()
            fake_client._rest_request.side_effect = _fake_rest

            with (
                mock.patch("bitcoin_review_bot.direct_sync.resolve_secret", return_value="ghp_test"),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(base_sha, base_sha)),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.run_git",
                    return_value=subprocess.CompletedProcess(["git"], 0, "", ""),
                ),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient", return_value=fake_client),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_app", None)),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._checkout_target_pr_for_review",
                    return_value=(base_sha, head_sha),
                ),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok)
            self.assertEqual(seen_calls, [(67, True)])
            # Posted new review comment
            self.assertTrue(any(m == "POST" and p.endswith("/issues/67/comments") for m, p, _ in rest_calls))
            # Collapsed prior bot review comment (6666)
            patch_calls = [(p, body) for m, p, body in rest_calls if m == "PATCH" and p.endswith("/issues/comments/6666")]
            self.assertEqual(len(patch_calls), 1)
            self.assertIn("<!-- review-bot-superseded -->", str(patch_calls[0][1]))
            # NEVER touched any labels endpoint (even though help_wanted=True and reviewed_label="audited")
            label_calls = [p for _, p, _ in rest_calls if "/labels" in p]
            self.assertEqual(label_calls, [], f"Expected zero label API calls, got: {label_calls}")
            # Queue file cleared after processing #67 and dropping closed #99
            self.assertEqual(load_manual_rereview_queue(work_dir), [])
            self.assertFalse(manual_rereview_queue_path(work_dir).exists())

    def test_semantic_compile_conflict_parks_on_issue_and_auto_unblocks_on_header_change(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem_path = root / "secrets" / "github-app.pem"
            pem_path.parent.mkdir(parents=True, exist_ok=True)
            pem_path.write_text("dummy-pem", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(
                clone_dir,
                {
                    "src/primitives/transaction.h": "struct CTransaction { int old_ctor; };\n",
                    "src/bench/ccoins.cpp": "int bench_v1 = 1;\n",
                    "doc/notes.md": "v1\n",
                },
                "init",
            )
            # Target master advance 1 (Cycle 2): docs-only change (must NOT retry semantic conflict)
            run_git(["checkout", "-b", "target_docs", c0], cwd=clone_dir)
            c_docs = _commit(clone_dir, {"doc/notes.md": "v2 docs only\n"}, "doc: update notes")

            # Target master advance 2 (Cycle 3): header change on src/primitives/transaction.h
            c_header = _commit(
                clone_dir,
                {"src/primitives/transaction.h": "struct CTransaction { int new_ctor; };\n"},
                "primitives: add new CTransaction ctor",
            )

            # Upstream adds prereq header commit (c_prereq), then bench PR merge (c_merge) touching only src/bench/ccoins.cpp
            run_git(["checkout", "master"], cwd=clone_dir)
            c_prereq = _commit(
                clone_dir,
                {"src/primitives/transaction.h": "struct CTransaction { int new_ctor; };\n"},
                "primitives: add new CTransaction ctor",
            )
            run_git(["checkout", "-b", "pr-37135", c_prereq], cwd=clone_dir)
            _commit(
                clone_dir,
                {"src/bench/ccoins.cpp": "int bench_v2 = 2; // uses new_ctor\n"},
                "bench: use new CTransaction ctor",
            )
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(
                ["merge", "--no-ff", "pr-37135", "-m", "Merge bitcoin/bitcoin#37135: bench: declarative tx"],
                cwd=clone_dir,
            )
            c_merge = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            run_git(["update-ref", "refs/remotes/upstream/master", c_merge], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem_path,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                direct_sync=dc_replace(base_cfg.direct_sync, review_target_prs=False),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c_prereq,
                    "last_target_base_sha": c0,
                    "conflicts": [],
                    "pending_conflicts": {},
                },
            )

            created_issues: list[dict[str, Any]] = []
            patched_issues: list[tuple[int, dict[str, Any]]] = []
            created_prs: list[dict[str, Any]] = []
            pipeline_calls: list[dict[str, Any]] = []
            compile_fails = {"active": True}

            def _fake_rest(method: str, path: str, token: str, **kwargs: Any) -> tuple[int, str]:
                payload = kwargs.get("payload")
                if method == "GET" and "/pulls?" in path:
                    return 200, "[]"
                if method == "GET" and "/issues?" in path:
                    return 200, "[]"
                if method == "POST" and path.endswith("/issues"):
                    created_issues.append(dict(payload or {}))
                    return 201, json.dumps({"number": 55, "html_url": "https://github.com/example-org/example-repo/issues/55"})
                if method == "PATCH" and path.endswith("/issues/55"):
                    patched_issues.append((55, dict(payload or {})))
                    return 200, json.dumps({"number": 55})
                if method == "POST" and path.endswith("/pulls"):
                    created_prs.append(dict(payload or {}))
                    return 201, json.dumps({"number": 70, "html_url": "https://github.com/example-org/example-repo/pull/70"})
                if method == "POST" and "/comments" in path:
                    return 201, json.dumps({"id": 777, "user": {"id": 1, "type": "Bot"}})
                return 200, "{}"

            def _fake_pipeline(
                cfg_arg: BotConfig,
                pr_arg: PullRequestInfo,
                *,
                dynamic_repo_url: str = "",
                dynamic_base_sha: str = "",
                dynamic_head_sha: str = "",
                dynamic_patch_text: str = "",
                abort_on_target_compile_fail: bool = False,
                **_kw: Any,
            ) -> PipelineResult:
                pipeline_calls.append(
                    {
                        "pr_base": pr_arg.base_sha,
                        "pr_head": pr_arg.head_sha,
                        "dynamic_repo_url": dynamic_repo_url,
                        "dynamic_base_sha": dynamic_base_sha,
                        "dynamic_head_sha": dynamic_head_sha,
                        "has_patch": bool(dynamic_patch_text),
                        "abort_on_target_compile_fail": abort_on_target_compile_fail,
                    }
                )
                if compile_fails["active"]:
                    return PipelineResult(
                        pr_number=pr_arg.number,
                        ok=False,
                        target_compile_failed=True,
                        target_compile_error=(
                            "/data/worktrees/dynamic/src/bench/ccoins.cpp:1:10: error: "
                            "no matching constructor for initialization of 'const CTransaction'\n"
                        ),
                    )
                return PipelineResult(pr_number=pr_arg.number, ok=True, final_markdown="LGTM!\nTriage: routine")

            fake_client = mock.MagicMock()
            fake_client._rest_request.side_effect = _fake_rest
            current_target = {"sha": c0}
            real_run_git = run_git

            def _patched_run_git(args: Sequence[str], *, cwd: Path, timeout_s: float = 120.0, env: Any = None, check: bool = True) -> subprocess.CompletedProcess[str]:
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            with (
                mock.patch("bitcoin_review_bot.direct_sync.resolve_secret", return_value="ghp_test"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient", return_value=fake_client),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_app", None)),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch(
                    "bitcoin_review_bot.direct_sync._ensure_sync_clone",
                    side_effect=lambda *_a, **_kw: (c_merge, current_target["sha"]),
                ),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                # Cycle 1: clean cherry-pick fails target compile -> parked on Issue #55, 0 PRs opened
                ok1 = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)
                self.assertTrue(ok1)
                self.assertEqual(len(pipeline_calls), 1)
                self.assertEqual(pipeline_calls[0]["pr_base"], c0)
                self.assertEqual(pipeline_calls[0]["dynamic_repo_url"], "https://github.com/example-org/example-repo.git")
                self.assertEqual(pipeline_calls[0]["dynamic_base_sha"], c0)
                self.assertEqual(pipeline_calls[0]["dynamic_head_sha"], c0)
                self.assertTrue(pipeline_calls[0]["has_patch"])
                self.assertTrue(pipeline_calls[0]["abort_on_target_compile_fail"])
                self.assertEqual(len(created_prs), 0)
                self.assertEqual(len(created_issues), 1)
                self.assertIn("Semantic conflict", created_issues[0]["body"])
                self.assertIn("no matching constructor", created_issues[0]["body"])
                st1 = load_direct_sync_state(st_path)
                self.assertEqual(st1["pending_conflicts"][c_merge]["kind"], "semantic_compile")
                self.assertEqual(st1["conflict_tracking_issue_number"], 55)
                self.assertEqual(st1["daily_reviews"]["count"], 0)

                # Cycle 2: target master advances on docs only -> semantic conflict NOT retried
                current_target["sha"] = c_docs
                ok2 = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)
                self.assertTrue(ok2)
                self.assertEqual(len(pipeline_calls), 1)

                # Cycle 3: target master merges prerequisite header (src/primitives/transaction.h)
                # -> semantic conflict auto-retries even though PR only changed src/bench/ccoins.cpp!
                compile_fails["active"] = False
                current_target["sha"] = c_header
                ok3 = run_direct_sync_cycle(cfg, pipeline_runner=_fake_pipeline)
                self.assertTrue(ok3)
                self.assertEqual(len(pipeline_calls), 2)
                self.assertEqual(len(created_prs), 1)
                st3 = load_direct_sync_state(st_path)
                self.assertEqual(st3["pending_conflicts"], {})
                self.assertTrue(any(p.get("state") == "closed" for _, p in patched_issues))

    def test_open_pr_files_cache_and_overlapping_open_prs_ranking(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _format_overlapping_open_prs,
            _refresh_open_pr_files_cache,
        )

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp)
            file_fetches: list[str] = []

            class _FakeRest:
                def _rest_request(self, method: str, path: str, _token: str, **_kw: object) -> tuple[int, str]:
                    file_fetches.append(path)
                    if "/pulls/20/files" in path:
                        return 200, json.dumps(
                            [{"filename": "src/httprpc.cpp"}, {"filename": "src/rpc/request.h"}]
                        )
                    if "/pulls/74/files" in path:
                        return 200, json.dumps(
                            [{"filename": "src/httprpc.cpp"}, {"filename": "src/rpc/request.h"}, {"filename": "doc/rpc.md"}]
                        )
                    if "/pulls/80/files" in path:
                        return 200, json.dumps([{"filename": "doc/rpc.md"}])
                    return 404, "{}"

            open_prs = [
                {
                    "number": 20,
                    "state": "open",
                    "draft": False,
                    "title": "[Review] Merge bitcoin/bitcoin#36758: rpc: handle malformed jsonrpc 2.0",
                    "base": {"ref": "master"},
                    "head": {"sha": "1" * 40},
                },
                {
                    "number": 74,
                    "state": "open",
                    "draft": True,
                    "title": "CI for experimental rpc draft",
                    "base": {"ref": "master"},
                    "head": {"sha": "2" * 40},
                },
                {
                    "number": 80,
                    "state": "open",
                    "draft": False,
                    "title": "Docs only PR",
                    "base": {"ref": "master"},
                    "head": {"sha": "3" * 40},
                },
            ]

            rest = _FakeRest()
            idx1 = _refresh_open_pr_files_cache(
                work_dir,
                rest,  # type: ignore[arg-type]
                "tok",
                "example-org/bitcoin",
                "master",
                open_prs,
            )
            self.assertEqual(len(file_fetches), 3)
            self.assertIn(20, idx1)
            self.assertIn(74, idx1)

            # Second cycle with identical head SHAs makes 0 API calls
            idx2 = _refresh_open_pr_files_cache(
                work_dir,
                rest,  # type: ignore[arg-type]
                "tok",
                "example-org/bitcoin",
                "master",
                open_prs,
            )
            self.assertEqual(len(file_fetches), 3)
            self.assertEqual(set(idx2.keys()), {20, 74, 80})

            # Formatting ranks Ready PR #20 (src/ overlap) above Draft PR #74 and doc-only PR #80,
            # neutralizes cross-repo refs, and excludes self_pr_number
            md = _format_overlapping_open_prs(
                idx2,
                ["src/httprpc.cpp", "src/rpc/request.h", "doc/rpc.md"],
            )
            lines = md.splitlines()
            self.assertIn("PR #20 [Ready]", lines[1])
            self.assertIn("`bitcoin/bitcoin#36758`", lines[1])
            self.assertIn("PR #80 [Ready]", lines[2])
            self.assertIn("PR #74 [Draft]", lines[3])

            md_excluded = _format_overlapping_open_prs(
                idx2,
                ["src/httprpc.cpp"],
                exclude_pr_number=20,
            )
            self.assertNotIn("PR #20", md_excluded)
            self.assertIn("PR #74 [Draft]", md_excluded)

    def test_post_review_after_publish_all_six_paths_fail_open_and_webhook_override(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"

            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() {\n    return 0;\n}\n"}, "Base")
            c_prereq = _commit(clone_dir, {"src/a.cpp": "int f() {\n    int g = 1;\n    return 0;\n}\n"}, "Prereq")
            run_git(["checkout", "-b", "pr_c", c_prereq], cwd=clone_dir)
            _commit(clone_dir, {"src/a.cpp": "int f() {\n    int g = 1;\n    return 2;\n}\n"}, "Feat")
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(["merge", "--no-ff", "pr_c", "-m", "Merge bitcoin/bitcoin#39001: feat"], cwd=clone_dir)
            c_conflict = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            c_clean = _commit(clone_dir, {"doc/p1.md": "hello\n"}, "Merge bitcoin/bitcoin#39002: docs")
            c_p1_cached = _commit(clone_dir, {"doc/p2.md": "world\n"}, "Merge bitcoin/bitcoin#39003: docs2")
            c_p1_resume = _commit(clone_dir, {"doc/p3.md": "resume\n"}, "Merge bitcoin/bitcoin#39004: resume")
            run_git(["update-ref", "refs/remotes/upstream/master", c_p1_resume], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None

            post_review_webhook = "https://discord.com/api/webhooks/777/post-review-secret-xyz"
            worker_secret = "worker-token-secret-abc"
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                pipeline=dc_replace(base_cfg.pipeline, post_review_auditor="agy_cli"),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=True,
                    trusted_authors=("trusted_dev",),
                    cleanup_fork_branches=False,
                ),
                audit_worker=AuditWorkerConfig(
                    url="http://127.0.0.1:8787",
                    token_env="TEST_AW_TOKEN",
                    dynamic_enabled=False,
                ),
                webhook=WebhookConfig(
                    url="",
                    url_env="UNSET_PRIMARY_WEBHOOK",
                    post_review_url=post_review_webhook,
                ),
            )

            env = {
                "GH_TOKEN": "ghp_fork_tok",
                "TEST_AW_TOKEN": worker_secret,
                "UNSET_PRIMARY_WEBHOOK": "",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }

            # 0. Direct helper checks: dry_run / empty auditor skip, and not-enabled notifier still sends to post_review_url
            embed_posts: list[tuple[str, dict[str, Any]]] = []

            def _fake_http_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
                embed_posts.append((url, json.loads(body.decode("utf-8"))))
                return 204

            disabled_primary_notifier = DiscordWebhookNotifier(
                "",
                http_post_fn=_fake_http_post,
                sleep_fn=lambda _: None,
            )
            self.assertFalse(disabled_primary_notifier.enabled)

            with mock.patch.dict(os.environ, env, clear=False):
                # dry_run=True -> skipped
                with mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit") as m_skip_dry:
                    self.assertIsNone(
                        _run_post_review_after_publish(
                            cfg,
                            posted_review="> **Risk:** Low\n\nTriage: routine",
                            dry_run=True,
                        )
                    )
                    m_skip_dry.assert_not_called()

                # post_review_auditor="" -> skipped
                cfg_disabled = dc_replace(cfg, pipeline=dc_replace(cfg.pipeline, post_review_auditor=""))
                with mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit") as m_skip_off:
                    self.assertIsNone(
                        _run_post_review_after_publish(
                            cfg_disabled,
                            posted_review="> **Risk:** Low\n\nTriage: routine",
                        )
                    )
                    m_skip_off.assert_not_called()

                # Active with disabled primary notifier + post_review_url override -> runs & sends embed + redacts secrets
                fake_rep = PostReviewReport(
                    ok=True,
                    verdict="good",
                    summary_markdown="Meta-Verdict: GOOD\nClean.",
                    backend_name="agy_cli",
                    model="gemini-4-neon-high",
                    usage=TokenUsage(total=50),
                )
                seen_audit_calls: list[dict[str, Any]] = []

                def _spy_run_post_review(cfg_arg, **kwargs):  # noqa: ANN001
                    seen_audit_calls.append(kwargs)
                    return fake_rep

                with mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_spy_run_post_review):
                    rep = _run_post_review_after_publish(
                        cfg,
                        posted_review="> **Risk:** Low\n\nTriage: routine",
                        pr_url="https://github.com/example-org/example-repo/pull/10",
                        pr_number=10,
                        title="Test",
                        head_sha=c0,
                        action="opened",
                        mode="fast_path",
                        notifier=disabled_primary_notifier,
                    )
                self.assertIs(rep, fake_rep)
                self.assertEqual(len(seen_audit_calls), 1)
                self.assertIn(post_review_webhook, seen_audit_calls[0]["extra_secrets"])
                self.assertIn(worker_secret, seen_audit_calls[0]["extra_secrets"])
                self.assertEqual(len(embed_posts), 1)
                self.assertEqual(embed_posts[0][0], post_review_webhook)

                # Fail-open when run_post_review_audit raises
                stderr_fo = io.StringIO()
                with (
                    mock.patch(
                        "bitcoin_review_bot.direct_sync.run_post_review_audit",
                        side_effect=RuntimeError(f"crashed with {post_review_webhook}"),
                    ),
                    mock.patch("sys.stderr", stderr_fo),
                ):
                    self.assertIsNone(
                        _run_post_review_after_publish(
                            cfg,
                            posted_review="> **Risk:** Low\n\nTriage: routine",
                            pr_number=10,
                            notifier=disabled_primary_notifier,
                        )
                    )
                self.assertNotIn("post-review-secret-xyz", stderr_fo.getvalue())
                self.assertIn("[REDACTED]", stderr_fo.getvalue())

            # Now test ALL 6 publish paths!
            audit_calls: list[dict[str, Any]] = []
            embed_posts.clear()

            def _record_post_review(cfg_arg, **kwargs):  # noqa: ANN001
                audit_calls.append(kwargs)
                return PostReviewReport(
                    ok=True,
                    verdict="good",
                    summary_markdown="Meta-Verdict: GOOD",
                    backend_name="agy_cli",
                )

            st_path = state_file_path(cfg.repository.work_dir)
            real_run_git = run_git

            def _skip_push_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(args, 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_record_post_review),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_skip_push_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                # Path 1: _reconcile_auto_resolved_prs
                auto_state = {
                    "auto_resolved_prs": {
                        "77": {
                            "upstream_base_sha": c_prereq,
                            "upstream_head_sha": c_conflict,
                            "mirror_branch": "mirror/pr-77",
                            "bot_pushed_sha": "9" * 40,
                            "conflict_files": ["src/a.cpp"],
                            "pr_title": "Auto PR",
                        }
                    }
                }
                _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_prereq,
                    fork_token="ghp_fork_tok",
                    read_token="ghp_fork_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=mock.MagicMock(
                        _rest_request=mock.MagicMock(
                            return_value=(200, json.dumps({"state": "open", "draft": True, "head": {"sha": "9" * 40}}))
                        )
                    ),
                    state=auto_state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=lambda c, p, **kw: PipelineResult(
                        pr_number=p.number,
                        final_markdown="> **Risk:** Low\n\nTriage: routine",
                        ok=True,
                    ),
                    notifier=disabled_primary_notifier,
                )
                self.assertEqual(len(audit_calls), 1)
                self.assertEqual(audit_calls[-1]["pr_number"], 77)
                self.assertIsNotNone(audit_calls[-1]["pipeline_result"])

                # Path 2: _reconcile_pending_conflicts
                pending_state = {
                    "conflicts": [c_conflict],
                    "pending_conflicts": {
                        c_conflict: {
                            "upstream_base_sha": c_prereq,
                            "pr_title": "Pending PR",
                            "conflict_files": ["src/a.cpp"],
                            "reason": "prior conflict",
                            "recorded_at": "2026-12-01T00:00:00Z",
                        }
                    },
                }
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._find_existing_target_pr", return_value=""),
                    mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                    mock.patch(
                        "bitcoin_review_bot.direct_sync._publish_branch_and_pr",
                        side_effect=lambda *_a, **kw: (kw["on_pr_created"](88, "https://github.com/example-org/example-repo/pull/88"), "https://github.com/example-org/example-repo/pull/88")[1],
                    ),
                ):
                    _reconcile_pending_conflicts(
                        cfg,
                        cfg.direct_sync,
                        prev_target_base_sha=c0,
                        target_base_sha=c_prereq,
                        fork_token="ghp_fork_tok",
                        read_token="ghp_fork_tok",
                        get_app_token=lambda: "ghs_tok",
                        rest_client=mock.MagicMock(),
                        recent_target_prs=[],
                        fork_owner="example-user",
                        state=pending_state,
                        state_path=st_path,
                        daily_count=0,
                        processed_new=0,
                        limit=5,
                        dry_run=False,
                        secrets=(),
                        pipeline_runner=lambda c, p, **kw: PipelineResult(
                            pr_number=p.number,
                            final_markdown="> **Risk:** Low\n\nTriage: routine",
                            ok=True,
                        ),
                        notifier=disabled_primary_notifier,
                    )
                self.assertEqual(len(audit_calls), 2)
                self.assertEqual(audit_calls[-1]["pr_number"], 88)
                self.assertEqual(audit_calls[-1]["action"], "opened (unblocked conflict)")

                # Path 3 (P0 manual re-review), Path 4 (P1a resume), Path 5 (P1 fresh + cached), Path 6 (P2 fresh + cached)
                # Seed P0 manual re-review for PR #11
                enqueue_manual_rereview(cfg.repository.work_dir, 11)

                # Seed state at c_conflict so P1 visits: c_clean (fresh), c_p1_cached (from_cache=True), c_p1_resume (P1a resume)
                save_direct_sync_state(st_path, {"last_seen_sha": c_conflict, "last_target_base_sha": c0})

                # Cached pending audit for c_p1_cached (created_pr_number=None -> P1 from_cache=True)
                _save_pending_audit(
                    _pending_upstream_cache_path(cfg.repository.work_dir, c_p1_cached),
                    {
                        "target_repo": cfg.direct_sync.target_repo,
                        "pr_number": 0,
                        "base_sha": c_clean,
                        "head_sha": c_p1_cached,
                        "final_markdown": "Cached P1 audit\nTriage: routine",
                        "help_wanted": False,
                        "degraded": False,
                        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "created_pr_number": None,
                        "created_pr_url": "",
                    },
                )
                # Cached pending audit for c_p1_resume (created_pr_number=104 -> P1a resume!)
                _save_pending_audit(
                    _pending_upstream_cache_path(cfg.repository.work_dir, c_p1_resume),
                    {
                        "target_repo": cfg.direct_sync.target_repo,
                        "pr_number": 0,
                        "base_sha": c_p1_cached,
                        "head_sha": c_p1_resume,
                        "final_markdown": "Resumed P1a audit\nTriage: routine",
                        "help_wanted": False,
                        "degraded": False,
                        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "created_pr_number": 104,
                        "created_pr_url": "https://github.com/example-org/example-repo/pull/104",
                        "resolved_head_sha": c_p1_resume,
                    },
                )
                # Cached pending audit for target PR #22 (P2 from_cache=True)
                _save_pending_audit(
                    _pending_target_pr_cache_path(cfg.repository.work_dir, 22, "2" * 40),
                    {
                        "target_repo": cfg.direct_sync.target_repo,
                        "pr_number": 22,
                        "base_sha": c0,
                        "head_sha": "2" * 40,
                        "final_markdown": "Cached P2 audit\nTriage: routine",
                        "help_wanted": False,
                        "degraded": False,
                        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "created_pr_number": None,
                        "created_pr_url": "",
                    },
                )

                target_prs = [
                    {
                        "number": 11,
                        "state": "open",
                        "draft": False,
                        "title": "P0 Target PR",
                        "html_url": "https://github.com/example-org/example-repo/pull/11",
                        "user": {"login": "contributor", "type": "User"},
                        "labels": [],
                        "head": {"ref": "b11", "sha": "1" * 40, "user": {"login": "contributor"}},
                        "base": {"ref": "master", "sha": c0},
                        "body": "",
                    },
                    {
                        "number": 21,
                        "state": "open",
                        "draft": False,
                        "title": "P2 Fresh PR",
                        "html_url": "https://github.com/example-org/example-repo/pull/21",
                        "user": {"login": "trusted_dev", "type": "User"},
                        "labels": [],
                        "head": {"ref": "b21", "sha": "3" * 40, "user": {"login": "trusted_dev"}},
                        "base": {"ref": "master", "sha": c0},
                        "body": "",
                    },
                    {
                        "number": 22,
                        "state": "open",
                        "draft": False,
                        "title": "P2 Cached PR",
                        "html_url": "https://github.com/example-org/example-repo/pull/22",
                        "user": {"login": "trusted_dev", "type": "User"},
                        "labels": [],
                        "head": {"ref": "b22", "sha": "2" * 40, "user": {"login": "trusted_dev"}},
                        "base": {"ref": "master", "sha": c0},
                        "body": "",
                    },
                ]

                created_counter = {"n": 100}
                published_meta: list[dict[str, Any]] = []

                def _fake_publish_cycle(cfg_arg, ds_arg, **kwargs):  # noqa: ANN001
                    published_meta.append(
                        {
                            "mode": kwargs.get("mode"),
                            "head_sha": kwargs.get("head_sha"),
                            "cherry_commit_sha": kwargs.get("cherry_commit_sha"),
                            "existing_pr_number": kwargs.get("existing_pr_number"),
                        }
                    )
                    if kwargs.get("existing_pr_number"):
                        return kwargs.get("existing_pr_url") or f"https://github.com/example-org/example-repo/pull/{kwargs['existing_pr_number']}"
                    created_counter["n"] += 1
                    num = created_counter["n"]
                    url = f"https://github.com/example-org/example-repo/pull/{num}"
                    if kwargs.get("on_pr_created"):
                        kwargs["on_pr_created"](num, url)
                    return url

                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1_resume, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                    mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=target_prs),
                    mock.patch("bitcoin_review_bot.direct_sync._fetch_target_pr_by_number", return_value=target_prs[0]),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                    mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", side_effect=_fake_publish_cycle),
                    mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"])),
                    mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", return_value=500),
                ):
                    ok_cycle = run_direct_sync_cycle(
                        cfg,
                        max_prs=10,
                        pipeline_runner=lambda c, p, **kw: PipelineResult(
                            pr_number=p.number,
                            final_markdown=f"Fresh review for #{p.number}\nTriage: routine",
                            ok=True,
                        ),
                        webhook_notifier=disabled_primary_notifier,
                    )

                self.assertTrue(ok_cycle)
                # 2 earlier (auto-drop + pending) + P0(#11) + P1(c_clean) + P1(c_p1_cached) + P1a(c_p1_resume) + P2(#21) + P2(#22) = 8 calls!
                self.assertEqual(len(audit_calls), 8)
                self.assertEqual(len(embed_posts), 8)

                p0_call, p1_fresh_call, p1_cached_call, p1a_resume_call, p2_fresh_call, p2_cached_call = audit_calls[2:]
                self.assertEqual(p0_call["pr_number"], 11)
                self.assertIsNotNone(p0_call["pipeline_result"])
                self.assertEqual(p1_fresh_call["head_sha"], published_meta[0]["cherry_commit_sha"] or c_clean)
                self.assertIsNotNone(p1_fresh_call["pipeline_result"])
                self.assertEqual(p1_cached_call["head_sha"], published_meta[1]["cherry_commit_sha"] or c_p1_cached)
                self.assertIsNone(p1_cached_call["pipeline_result"])
                self.assertEqual(p1a_resume_call["pr_number"], 104)
                self.assertEqual(p1a_resume_call["action"], "opened")
                self.assertEqual(p1a_resume_call["mode"], "resume")
                self.assertEqual(p1a_resume_call["head_sha"], c_p1_resume)
                self.assertIsNone(p1a_resume_call["pipeline_result"])
                self.assertEqual(p2_fresh_call["pr_number"], 21)
                self.assertEqual(p2_fresh_call["head_sha"], "3" * 40)
                self.assertIsNotNone(p2_fresh_call["pipeline_result"])
                self.assertEqual(p2_cached_call["pr_number"], 22)
                self.assertEqual(p2_cached_call["head_sha"], "2" * 40)
                self.assertIsNone(p2_cached_call["pipeline_result"])

    def test_security_hold_across_all_five_publish_paths_and_publish_held_overrides(self) -> None:
        from dataclasses import replace as dc_replace
        from bitcoin_review_bot.direct_sync import (
            _normalize_pr_reviews,
            _select_target_pr_queue,
            enqueue_manual_rereview,
            enqueue_publish_held,
            load_manual_rereview_queue,
            load_publish_held_queue,
            publish_held_queue_path,
        )
        from bitcoin_review_bot.models import ReproFindingResult, ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import load_private_repro_bundle

        def _make_held_result(pr_num: int, title_label: str) -> PipelineResult:
            repro = ReproVerificationSummary(
                ran=True,
                verified_count=1,
                security_hold=True,
                security_hold_reasons=("ASan heap-buffer-overflow in src/cluster_linearize.h",),
                results=(
                    ReproFindingResult(
                        finding_title=f"Overflow in {title_label}",
                        severity="Bug",
                        mode="boost_unit",
                        target_file="src/test/cluster_linearize_tests.cpp",
                        test_case_name="audit_repro_overflow",
                        test_code="BOOST_CHECK(false);",
                        repro_command="bin/test_bitcoin --run_test=cluster_linearize_tests/audit_repro_overflow",
                        outcome="REPRODUCED_REGRESSION",
                        attempts=1,
                        crash_signature="AddressSanitizer: heap-buffer-overflow",
                        security_sensitive=True,
                        security_reason="ASan heap-buffer-overflow in src/cluster_linearize.h",
                    ),
                ),
            )
            body = (
                f"> **Risk:** High | **Triage:** `help-wanted`\n\n"
                f"## Summary\nFound critical bug in {title_label}.\n\n"
                "Triage: help-wanted\n\n---\n"
                "<details>\n<summary>📊 Token Usage & Review Stats</summary>\n\n| Stage | Model |\n</details>\n"
            )
            return PipelineResult(
                pr_number=pr_num,
                final_markdown=body,
                help_wanted=True,
                ok=True,
                repro_result=repro,
                security_hold=True,
                security_hold_reason="ASan heap-buffer-overflow in src/cluster_linearize.h",
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"

            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() {\n    return 0;\n}\n"}, "Base")
            c_prereq = _commit(clone_dir, {"src/a.cpp": "int f() {\n    int g = 1;\n    return 0;\n}\n"}, "Prereq")
            run_git(["checkout", "-b", "pr_c", c_prereq], cwd=clone_dir)
            _commit(clone_dir, {"src/a.cpp": "int f() {\n    int g = 1;\n    return 2;\n}\n"}, "Feat")
            run_git(["checkout", "master"], cwd=clone_dir)
            run_git(["merge", "--no-ff", "pr_c", "-m", "Merge bitcoin/bitcoin#41001: feat"], cwd=clone_dir)
            c_conflict = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()
            c_p1 = _commit(clone_dir, {"src/cluster_linearize.h": "// changed\n"}, "Merge bitcoin/bitcoin#41002: p1 sec")
            run_git(["update-ref", "refs/remotes/upstream/master", c_p1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None

            post_review_webhook = "https://discord.com/api/webhooks/888/sec-hold-secret-url"
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="audited", help_wanted_label="help wanted"),
                pipeline=dc_replace(base_cfg.pipeline, post_review_auditor="agy_cli", max_comment_chars=60000),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=True,
                    trusted_authors=("trusted_dev",),
                    cleanup_fork_branches=False,
                    max_reviews_per_day=50,
                ),
                webhook=WebhookConfig(
                    url="",
                    url_env="UNSET_PRIMARY_WEBHOOK",
                    post_review_url=post_review_webhook,
                ),
            )
            env = {
                "GH_TOKEN": "ghp_fork_sec_tok",
                "UNSET_PRIMARY_WEBHOOK": "",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            st_path = state_file_path(cfg.repository.work_dir)

            embed_posts: list[tuple[str, dict[str, Any]]] = []

            def _fake_http_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
                embed_posts.append((url, json.loads(body.decode("utf-8"))))
                return 204

            notifier = DiscordWebhookNotifier(
                "",
                http_post_fn=_fake_http_post,
                sleep_fn=lambda _: None,
            )

            # Verify _normalize_pr_reviews omits security_hold unless True
            self.assertEqual(
                _normalize_pr_reviews({"10": {"count": 1, "last_head_sha": "a" * 40, "security_hold": False}}),
                {"10": {"count": 1, "last_head_sha": "a" * 40}},
            )
            self.assertEqual(
                _normalize_pr_reviews({"10": {"count": 1, "last_head_sha": "a" * 40, "security_hold": True}}),
                {"10": {"count": 1, "last_head_sha": "a" * 40, "security_hold": True}},
            )

            real_run_git = run_git
            git_pushes: list[list[str]] = []

            def _spy_run_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    git_pushes.append(list(args))
                    return subprocess.CompletedProcess(args, 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_spy_run_git),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.run_post_review_audit",
                    return_value=PostReviewReport(
                        ok=True,
                        verdict="good",
                        summary_markdown="GOOD",
                        backend_name="agy_cli",
                    ),
                ) as mock_post_review,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                # --- Path 5: auto_drop under security_hold ---
                auto_state = {
                    "auto_resolved_prs": {
                        "77": {
                            "upstream_base_sha": c_prereq,
                            "upstream_head_sha": c_conflict,
                            "mirror_branch": "mirror/pr-77",
                            "bot_pushed_sha": "9" * 40,
                            "conflict_files": ["src/a.cpp"],
                            "pr_title": "Auto PR 77",
                        }
                    }
                }
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._post_upstream_pr_comment_and_labels") as m_auto_comment,
                    mock.patch("bitcoin_review_bot.direct_sync._promote_draft_pr_to_ready") as m_auto_promote,
                ):
                    dc_auto, pn_auto, _, _ = _reconcile_auto_resolved_prs(
                        cfg,
                        cfg.direct_sync,
                        prev_target_base_sha=c0,
                        target_base_sha=c_prereq,
                        fork_token="ghp_fork_sec_tok",
                        read_token="ghp_fork_sec_tok",
                        get_app_token=lambda: "ghs_app_tok",
                        rest_client=mock.MagicMock(
                            _rest_request=mock.MagicMock(
                                return_value=(
                                    200,
                                    json.dumps({"state": "open", "draft": True, "node_id": "NODE_77", "head": {"sha": "9" * 40}}),
                                )
                            )
                        ),
                        state=auto_state,
                        state_path=st_path,
                        daily_count=0,
                        processed_new=0,
                        limit=5,
                        dry_run=False,
                        secrets=(),
                        pipeline_runner=lambda c, p, **kw: _make_held_result(p.number, "auto_drop"),
                        notifier=notifier,
                    )
                self.assertEqual(dc_auto, 1)
                self.assertEqual(pn_auto, 1)
                self.assertEqual(git_pushes, [])
                m_auto_comment.assert_not_called()
                m_auto_promote.assert_not_called()
                self.assertEqual(mock_post_review.call_count, 1)
                self.assertEqual(mock_post_review.call_args.kwargs["action"], "held")
                self.assertEqual(mock_post_review.call_args.kwargs["mode"], "auto_drop")
                st_auto = load_direct_sync_state(st_path)
                self.assertEqual(st_auto["auto_resolved_prs"], {})
                self.assertEqual(len(st_auto["held_security_reviews"]), 1)
                hold_id_auto = st_auto["held_security_reviews"][0]["hold_id"]
                self.assertEqual(st_auto["held_security_reviews"][0]["source_kind"], "auto_drop")
                self.assertFalse(st_auto["held_security_reviews"][0]["published"])
                self.assertTrue(load_private_repro_bundle(cfg.repository.work_dir, hold_id_auto)["post_review_completed"])

                # --- Path 4: pending_conflict under security_hold ---
                pending_state = {
                    "conflicts": [c_conflict],
                    "pending_conflicts": {
                        c_conflict: {
                            "upstream_base_sha": c_prereq,
                            "pr_title": "Pending PR 88",
                            "conflict_files": ["src/a.cpp"],
                            "reason": "prior conflict",
                            "recorded_at": "2026-12-01T00:00:00Z",
                        }
                    },
                }
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._find_existing_target_pr", return_value=""),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr") as m_pend_pub,
                ):
                    dc_p, pn_p, _, _, p_changed = _reconcile_pending_conflicts(
                        cfg,
                        cfg.direct_sync,
                        prev_target_base_sha=c0,
                        target_base_sha=c_prereq,
                        fork_token="ghp_fork_sec_tok",
                        read_token="ghp_fork_sec_tok",
                        get_app_token=lambda: "ghs_app_tok",
                        rest_client=mock.MagicMock(),
                        recent_target_prs=[],
                        fork_owner="example-user",
                        state=pending_state,
                        state_path=st_path,
                        daily_count=0,
                        processed_new=0,
                        limit=5,
                        dry_run=False,
                        secrets=(),
                        pipeline_runner=lambda c, p, **kw: _make_held_result(0, "pending_conflict"),
                        notifier=notifier,
                    )
                self.assertTrue(p_changed)
                self.assertEqual(dc_p, 1)
                self.assertEqual(pn_p, 1)
                m_pend_pub.assert_not_called()
                st_pend = load_direct_sync_state(st_path)
                self.assertEqual(st_pend["pending_conflicts"], {})
                self.assertEqual(st_pend["conflicts"], [])
                self.assertEqual(len(st_pend["held_security_reviews"]), 1)
                hold_id_pend = st_pend["held_security_reviews"][0]["hold_id"]
                self.assertEqual(st_pend["held_security_reviews"][0]["source_kind"], "pending_conflict")

                # --- Paths 1 (p1_upstream), 2 (p2_target_pr), and 3 (p0_manual_rereview) ---
                save_direct_sync_state(st_path, {"last_seen_sha": c_conflict, "last_target_base_sha": c0})
                enqueue_manual_rereview(cfg.repository.work_dir, 11, allow_security_publish=False)

                pr11 = {
                    "number": 11,
                    "state": "open",
                    "draft": False,
                    "title": "P0 Held PR 11",
                    "html_url": "https://github.com/example-org/example-repo/pull/11",
                    "user": {"login": "contributor", "type": "User"},
                    "labels": [{"name": "needs-audit"}],
                    "head": {"ref": "b11", "sha": "1" * 40, "user": {"login": "contributor"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                }
                pr21 = {
                    "number": 21,
                    "state": "open",
                    "draft": False,
                    "title": "P2 Held PR 21",
                    "html_url": "https://github.com/example-org/example-repo/pull/21",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [{"name": "needs-audit"}],
                    "head": {"ref": "b21", "sha": "2" * 40, "user": {"login": "trusted_dev"}},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                }

                pipeline_calls: list[int] = []

                def _sec_pipeline(c, pr_arg, **kw):  # noqa: ANN001
                    pipeline_calls.append(pr_arg.number)
                    return _make_held_result(pr_arg.number, f"pr-{pr_arg.number}")

                embed_posts.clear()
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                    mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[pr11, pr21]),
                    mock.patch("bitcoin_review_bot.direct_sync._fetch_target_pr_by_number", return_value=pr11),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                    mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"])),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr") as m_pub_pr,
                    mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels") as m_post_pr,
                ):
                    ok1 = run_direct_sync_cycle(
                        cfg,
                        max_prs=10,
                        pipeline_runner=_sec_pipeline,
                        webhook_notifier=notifier,
                    )
                self.assertTrue(ok1)
                self.assertEqual(pipeline_calls, [11, 0, 21])
                m_pub_pr.assert_not_called()
                m_post_pr.assert_not_called()
                # Immediate Post-Review QA ran for all 5 security holds (auto_drop, pending_conflict, p0, p1, p2)
                self.assertEqual(mock_post_review.call_count, 5)
                self.assertTrue(all(c.kwargs["action"] == "held" for c in mock_post_review.call_args_list))
                self.assertEqual(list(pending_audits_dir(cfg.repository.work_dir).glob("*.json")), [])
                self.assertEqual(load_manual_rereview_queue(cfg.repository.work_dir), [])

                st_held = load_direct_sync_state(st_path)
                self.assertEqual(st_held["last_seen_sha"], c_p1)
                self.assertEqual(st_held["daily_reviews"]["count"], 3)
                self.assertTrue(st_held["pr_reviews"]["11"]["security_hold"])
                self.assertEqual(st_held["pr_reviews"]["11"]["last_head_sha"], "1" * 40)
                self.assertTrue(st_held["pr_reviews"]["21"]["security_hold"])
                self.assertEqual(st_held["pr_reviews"]["21"]["last_head_sha"], "2" * 40)

                held_items = st_held["held_security_reviews"]
                self.assertEqual([h["source_kind"] for h in held_items], ["p0_manual_rereview", "p1_upstream", "p2_target_pr"])
                hold_id_p0 = held_items[0]["hold_id"]
                hold_id_p1 = held_items[1]["hold_id"]
                hold_id_p2 = held_items[2]["hold_id"]
                # 3 security-hold alerts + 3 immediate Post-Review QA embeds
                self.assertEqual(len(embed_posts), 6)
                hold_embeds = [
                    (u, p["embeds"][0])
                    for u, p in embed_posts
                    if p["embeds"][0]["title"] == "[SECURITY HOLD] PR / Commit Held From Public GitHub"
                ]
                self.assertEqual(len(hold_embeds), 3)
                for url_sent, embed_obj in hold_embeds:
                    self.assertEqual(url_sent, post_review_webhook)
                    self.assertIn("queue-publish-held", json.dumps(embed_obj))

                # Bundle files exist and contain release commands + metadata + post_review_completed
                p1_bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id_p1)
                self.assertFalse(p1_bundle["published"])
                self.assertTrue(p1_bundle["post_review_completed"])
                self.assertIn(f"queue-publish-held {hold_id_p1}", Path(held_items[1]["private_repro_path"]).read_text(encoding="utf-8"))
                self.assertIn(f"queue-dismiss-held {hold_id_p1}", Path(held_items[1]["private_repro_path"]).read_text(encoding="utf-8"))
                if os.name == "posix":
                    self.assertEqual(Path(held_items[1]["private_repro_path"]).stat().st_mode & 0o777, 0o600)

                # --- Next cycle skips held P1 commit and held P2/P0 PRs at same head_sha ---
                pipeline_calls.clear()
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[pr11, pr21]),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                ):
                    ok2 = run_direct_sync_cycle(
                        cfg,
                        max_prs=10,
                        pipeline_runner=_sec_pipeline,
                        webhook_notifier=notifier,
                    )
                self.assertTrue(ok2)
                self.assertEqual(pipeline_calls, [])

                # Sticky security hold: new head_sha on held PR #21 is STILL blocked by _select_target_pr_queue
                pr21_new = dict(pr21)
                pr21_new["head"] = {"ref": "b21", "sha": "9" * 40, "user": {"login": "trusted_dev"}}
                selected_new = _select_target_pr_queue(cfg, cfg.direct_sync, [pr21_new], st_held["pr_reviews"])
                self.assertEqual(selected_new, [])

                # --- queue-publish-held: dry-run, daily-cap bypass, default vs --include-repro, all 5 kinds, idempotency ---
                # 1. Dry-run does not mutate bundle, queue, or GitHub
                enqueue_publish_held(cfg.repository.work_dir, hold_id_p1, include_repro=False)
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr") as m_dry_pub,
                ):
                    ok_dry = run_direct_sync_cycle(cfg, dry_run=True, webhook_notifier=notifier)
                self.assertTrue(ok_dry)
                m_dry_pub.assert_not_called()
                self.assertFalse(load_private_repro_bundle(cfg.repository.work_dir, hold_id_p1)["published"])
                self.assertEqual(len(load_publish_held_queue(cfg.repository.work_dir)), 1)

                # 2. Enqueue P1 (default include_repro=False) + P2 (--include-repro) + P0 (--include-repro)
                #    + auto_drop + pending_conflict AT DAILY CAP & WITH NO NEW UPSTREAM COMMITS!
                enqueue_publish_held(cfg.repository.work_dir, hold_id_p2, include_repro=True)
                enqueue_publish_held(cfg.repository.work_dir, hold_id_p0, include_repro=True)
                enqueue_publish_held(cfg.repository.work_dir, hold_id_auto, include_repro=False)
                enqueue_publish_held(cfg.repository.work_dir, hold_id_pend, include_repro=True)

                cfg_at_cap = dc_replace(
                    cfg,
                    direct_sync=dc_replace(
                        cfg.direct_sync,
                        max_reviews_per_day=3,  # already at 3/3!
                        review_target_prs=False,  # idle cycle!
                    ),
                )
                published_branches: list[dict[str, Any]] = []
                posted_pr_reviews: list[dict[str, Any]] = []
                posted_auto_comments: list[dict[str, Any]] = []
                promoted_prs: list[int] = []

                def _cap_publish_pr(cfg_a, ds_a, **kw):  # noqa: ANN001
                    published_branches.append(kw)
                    if kw.get("on_pr_created"):
                        kw["on_pr_created"](300 + len(published_branches), f"https://github.com/o/r/pull/{300 + len(published_branches)}")
                    return f"https://github.com/o/r/pull/{300 + len(published_branches)}"

                def _cap_post_pr(cfg_a, ds_a, **kw):  # noqa: ANN001
                    posted_pr_reviews.append(kw)
                    return 700 + len(posted_pr_reviews)

                def _cap_auto_comment(cfg_a, ds_a, **kw):  # noqa: ANN001
                    posted_auto_comments.append(kw)
                    return 801

                def _cap_promote(rest_c, tok, node_id, *, pr_num, secrets=()):  # noqa: ANN001
                    promoted_prs.append(pr_num)
                    return True

                post_review_calls: list[dict[str, Any]] = []

                def _rec_post_review(cfg_a, **kw):  # noqa: ANN001
                    post_review_calls.append(kw)
                    return PostReviewReport(ok=True, verdict="good", summary_markdown="GOOD", backend_name="agy_cli")

                def _rel_rest(method: str, path: str, token: str, **kwargs: Any) -> tuple[int, str]:
                    if method == "GET" and path.endswith("/pulls/77"):
                        return (
                            200,
                            json.dumps(
                                {
                                    "number": 77,
                                    "state": "open",
                                    "draft": True,
                                    "node_id": "NODE_77",
                                    "head": {"sha": "9" * 40},
                                }
                            ),
                        )
                    return (200, "[]")

                embed_posts.clear()
                git_pushes.clear()
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                    mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                    mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", side_effect=_rel_rest),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr", side_effect=_cap_publish_pr),
                    mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", side_effect=_cap_post_pr),
                    mock.patch("bitcoin_review_bot.direct_sync._post_upstream_pr_comment_and_labels", side_effect=_cap_auto_comment),
                    mock.patch("bitcoin_review_bot.direct_sync._promote_draft_pr_to_ready", side_effect=_cap_promote),
                    mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_rec_post_review),
                ):
                    ok_rel = run_direct_sync_cycle(
                        cfg_at_cap,
                        pipeline_runner=lambda *a, **k: self.fail("publish-held must spend 0 pipeline calls"),
                        webhook_notifier=notifier,
                    )
                self.assertTrue(ok_rel)
                self.assertEqual(load_publish_held_queue(cfg.repository.work_dir), [])
                self.assertFalse(publish_held_queue_path(cfg.repository.work_dir).exists())

                # P1 (include_repro=False) & pending_conflict (include_repro=True)
                self.assertEqual(len(published_branches), 2)
                p1_md = str(published_branches[0]["audit_markdown"])
                pend_md = str(published_branches[1]["audit_markdown"])
                self.assertNotIn("<summary>Verified Repro", p1_md)
                self.assertIn("<summary>Verified Repro", pend_md)
                # Verified Repro placed immediately BEFORE stats footer
                self.assertLess(
                    pend_md.index("<summary>Verified Repro"),
                    pend_md.index("<summary>📊 Token Usage & Review Stats</summary>"),
                )

                # P2 (update_labels=True) & P0 (update_labels=False), both with include_repro=True
                self.assertEqual(len(posted_pr_reviews), 2)
                self.assertTrue(posted_pr_reviews[0]["update_labels"])
                self.assertFalse(posted_pr_reviews[1]["update_labels"])
                self.assertIn("<summary>Verified Repro", posted_pr_reviews[0]["audit_markdown"])
                self.assertLess(
                    posted_pr_reviews[0]["audit_markdown"].index("<summary>Verified Repro"),
                    posted_pr_reviews[0]["audit_markdown"].index("<summary>📊 Token Usage & Review Stats</summary>"),
                )

                # auto_drop force-pushed, commented, promoted Draft -> Ready
                self.assertEqual(len(git_pushes), 1)
                self.assertEqual(len(posted_auto_comments), 1)
                self.assertEqual(promoted_prs, [77])

                # Post-review deduplicated on the 2 include_repro=False releases (already QA'd on hold),
                # and re-run on the 3 include_repro=True releases with pipeline_result=None
                self.assertEqual(len(post_review_calls), 3)
                self.assertTrue(all(call["pipeline_result"] is None for call in post_review_calls))
                self.assertTrue(all("<summary>Verified Repro" in call["posted_review"] for call in post_review_calls))

                # Bundles & state marked published, security_hold cleared from pr_reviews
                st_after_rel = load_direct_sync_state(st_path)
                self.assertNotIn("security_hold", st_after_rel["pr_reviews"]["11"])
                self.assertNotIn("security_hold", st_after_rel["pr_reviews"]["21"])
                self.assertTrue(all(h["published"] for h in st_after_rel["held_security_reviews"]))
                self.assertTrue(load_private_repro_bundle(cfg.repository.work_dir, hold_id_p1)["published"])

                # 3. Idempotency: re-queueing an already-published hold_id drops without re-posting
                enqueue_publish_held(cfg.repository.work_dir, hold_id_p1, include_repro=False)
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                    mock.patch("bitcoin_review_bot.direct_sync._publish_branch_and_pr") as m_idem_pub,
                ):
                    ok_idem = run_direct_sync_cycle(cfg_at_cap, webhook_notifier=notifier)
                self.assertTrue(ok_idem)
                m_idem_pub.assert_not_called()
                self.assertEqual(load_publish_held_queue(cfg.repository.work_dir), [])

                # --- 4. --allow-security-publish override on P0 manual rereview ---
                enqueue_manual_rereview(cfg.repository.work_dir, 11, allow_security_publish=True)
                p0_override_posts: list[dict[str, Any]] = []
                with (
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_p1, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                    mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                    mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[pr11]),
                    mock.patch("bitcoin_review_bot.direct_sync._fetch_target_pr_by_number", return_value=pr11),
                    mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                    mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", side_effect=lambda *a, **k: (k["base_sha"], k["head_sha"])),
                    mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", side_effect=lambda *a, **kw: (p0_override_posts.append(kw), 999)[1]),
                    mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_rec_post_review),
                ):
                    ok_ovr = run_direct_sync_cycle(
                        cfg_at_cap,
                        pipeline_runner=_sec_pipeline,
                        webhook_notifier=notifier,
                    )
                self.assertTrue(ok_ovr)
                self.assertEqual(len(p0_override_posts), 1)
                self.assertFalse(p0_override_posts[0]["update_labels"])
                self.assertNotIn("security_hold", load_direct_sync_state(st_path)["pr_reviews"]["11"])

    def test_compose_held_publish_markdown_preserves_balanced_details_and_fence_on_truncation(self) -> None:
        from bitcoin_review_bot.direct_sync import _compose_held_publish_markdown

        stats_footer = (
            "\n\n---\n<details>\n<summary>📊 Token Usage & Review Stats</summary>\n\n"
            "| Stage | Model |\n</details>"
        )
        audit_prefix = "## Summary\n" + ("A" * 1850) + "\n\nTriage: help-wanted"
        audit_body = f"{audit_prefix}{stats_footer}"
        repro_block = (
            "<details>\n<summary>Verified Repro (1 finding)</summary>\n\n"
            "```cpp\n"
            + ("int x = 1;\n" * 60)
            + "```\n</details>"
        )

        # Case 1: review + stats fits, but leftover space for repro < 256 -> keep 100% of review
        # and stats intact and cleanly omit repro_block rather than truncating review findings.
        composed_omit = _compose_held_publish_markdown(
            audit_body,
            repro_block,
            include_repro=True,
            max_comment_chars=2100,
        )
        self.assertLessEqual(len(composed_omit), 2100)
        self.assertIn(audit_prefix, composed_omit)
        self.assertIn("Triage: help-wanted", composed_omit)
        self.assertIn("Token Usage & Review Stats", composed_omit)
        self.assertIn("verified repro omitted", composed_omit)
        self.assertEqual(composed_omit.lower().count("<details>"), composed_omit.lower().count("</details>"))
        self.assertEqual(composed_omit.count("```") % 2, 0)

        # Case 2: review + stats fits with >= 256 chars left for repro -> keep 100% of review
        # and stats intact while balanced-trimming repro_block.
        composed_trim = _compose_held_publish_markdown(
            audit_body,
            repro_block,
            include_repro=True,
            max_comment_chars=2400,
        )
        self.assertLessEqual(len(composed_trim), 2400)
        self.assertIn(audit_prefix, composed_trim)
        self.assertIn("Triage: help-wanted", composed_trim)
        self.assertIn("Token Usage & Review Stats", composed_trim)
        self.assertIn("<summary>Verified Repro (1 finding)</summary>", composed_trim)
        self.assertIn("verified repro truncated", composed_trim)
        self.assertEqual(composed_trim.lower().count("<details>"), composed_trim.lower().count("</details>"))
        self.assertEqual(composed_trim.count("```") % 2, 0)

        # Case 3: even review + stats alone exceeds max_comment_chars -> omit repro, keep stats
        # footer intact, and balanced-truncate review body.
        composed_small = _compose_held_publish_markdown(
            audit_body,
            repro_block,
            include_repro=True,
            max_comment_chars=1000,
        )
        self.assertLessEqual(len(composed_small), 1000)
        self.assertIn("Token Usage & Review Stats", composed_small)
        self.assertIn("verified repro omitted", composed_small)
        self.assertNotIn("Verified Repro (1 finding)", composed_small)
        self.assertEqual(composed_small.lower().count("<details>"), composed_small.lower().count("</details>"))
        self.assertEqual(composed_small.count("```") % 2, 0)

    def test_refresh_open_pr_files_cache_upstream_sha_and_legacy_backfill(self) -> None:
        from bitcoin_review_bot.direct_sync import _refresh_open_pr_files_cache

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_dir = root / "work"
            work_dir.mkdir()
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int a = 0;\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int a = 1;\n"}, "Commit 1")
            c2 = _commit(clone_dir, {"src/b.cpp": "int b = 2;\n"}, "Commit 2")
            self.assertTrue(c0)

            file_fetches: list[str] = []

            class _FakeRest:
                def _rest_request(self, method: str, path: str, _token: str, **_kw: object) -> tuple[int, str]:
                    file_fetches.append(path)
                    if "/pulls/10/files" in path:
                        return 200, json.dumps([{"filename": "src/a.cpp"}])
                    if "/pulls/11/files" in path:
                        return 200, json.dumps([{"filename": "src/b.cpp"}])
                    if "/pulls/12/files" in path:
                        return 200, json.dumps([{"filename": "doc/native.md"}])
                    return 404, "{}"

            open_prs = [
                {
                    "number": 10,
                    "state": "open",
                    "draft": False,
                    "title": "[Review] Merge #10",
                    "base": {"ref": "master"},
                    "head": {"ref": "mirror/pr-10", "sha": "1" * 40},
                    "body": f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c1}\n",
                },
                {
                    "number": 11,
                    "state": "open",
                    "draft": False,
                    "title": "[Review] Merge #11",
                    "base": {"ref": "master"},
                    "head": {"ref": f"mirror/pr-{c2[:10]}", "sha": "2" * 40},
                    "body": "No URL here",
                },
                {
                    "number": 12,
                    "state": "open",
                    "draft": False,
                    "title": "Native PR",
                    "base": {"ref": "master"},
                    "head": {"ref": "feature/native", "sha": "3" * 40},
                    "body": "Native target PR",
                },
            ]

            rest = _FakeRest()
            idx1 = _refresh_open_pr_files_cache(
                work_dir,
                rest,  # type: ignore[arg-type]
                "tok",
                "example-org/bitcoin",
                "master",
                open_prs,
                clone_dir=clone_dir,
            )
            self.assertEqual(len(file_fetches), 3)
            self.assertEqual(idx1[10]["upstream_sha"], c1.lower())
            self.assertEqual(idx1[11]["upstream_sha"], c2.lower())
            self.assertEqual(idx1[12]["upstream_sha"], "")

            cache_path = work_dir / "open_pr_files_cache.json"
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertEqual(cached["10"]["upstream_sha"], c1.lower())
            self.assertEqual(cached["11"]["upstream_sha"], c2.lower())
            self.assertEqual(cached["12"]["upstream_sha"], "")

            # Simulate legacy cache entries lacking "upstream_sha": must backfill with 0 /files API calls
            for k in list(cached.keys()):
                cached[k].pop("upstream_sha", None)
            cache_path.write_text(json.dumps(cached), encoding="utf-8")

            idx2 = _refresh_open_pr_files_cache(
                work_dir,
                rest,  # type: ignore[arg-type]
                "tok",
                "example-org/bitcoin",
                "master",
                open_prs,
                clone_dir=clone_dir,
            )
            self.assertEqual(len(file_fetches), 3)
            self.assertEqual(idx2[10]["upstream_sha"], c1.lower())
            self.assertEqual(idx2[11]["upstream_sha"], c2.lower())
            self.assertEqual(idx2[12]["upstream_sha"], "")

            backfilled = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertEqual(backfilled["10"]["upstream_sha"], c1.lower())
            self.assertEqual(backfilled["11"]["upstream_sha"], c2.lower())
            self.assertIn("upstream_sha", backfilled["12"])

    def test_format_overlapping_open_prs_ancestor_fallback_descendant_exclusion_and_cap(self) -> None:
        from bitcoin_review_bot.direct_sync import _format_overlapping_open_prs

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            c0 = _init_repo(repo, {"src/net.h": "void Foo();\n", "src/other.cpp": "int o = 0;\n"}, "Base")
            c_anc = _commit(repo, {"src/net.h": "void Foo();\nvoid Bar();\n"}, "Ancestor PR #30")
            c_up_base = _commit(repo, {"doc/base.md": "base\n"}, "Upstream base")
            c_blocked = _commit(repo, {"src/bench/foo.cpp": "int f() { return 1; }\n"}, "Blocked commit")
            c_desc = _commit(repo, {"src/desc.cpp": "int d = 1;\n"}, "Descendant PR #31")

            run_git(["checkout", "-b", "side", c0], cwd=repo)
            c_side = _commit(repo, {"src/other.cpp": "int o = 1;\n"}, "Side PR #32")
            run_git(["checkout", "master"], cwd=repo)

            open_pr_index = {
                30: {
                    "title": "Add Bar() in net.h",
                    "draft": False,
                    "upstream_sha": c_anc,
                    "files": frozenset({"src/net.h"}),
                },
                31: {
                    "title": "Future descendant PR",
                    "draft": False,
                    "upstream_sha": c_desc,
                    "files": frozenset({"src/desc.cpp"}),
                },
                32: {
                    "title": "Side branch overlapping other.cpp",
                    "draft": False,
                    "upstream_sha": c_side,
                    "files": frozenset({"src/other.cpp"}),
                },
            }

            # Zero file overlap, but clone_dir + upstream_base_sha yields ancestor PR #30 (excluding descendant #31)
            anc_only = _format_overlapping_open_prs(
                open_pr_index,
                ["src/bench/foo.cpp"],
                clone_dir=repo,
                upstream_base_sha=c_up_base,
                blocked_sha=c_blocked,
            )
            self.assertIn("Recent open upstream-ancestor PRs on the target branch", anc_only)
            self.assertIn("PR #30 [Ready] (upstream distance=1)", anc_only)
            self.assertIn("`src/net.h`", anc_only)
            self.assertNotIn("PR #31", anc_only)
            self.assertNotIn("PR #32", anc_only)

            # With file overlap on PR #32 AND ancestor PR #30, both sections are emitted
            both = _format_overlapping_open_prs(
                open_pr_index,
                ["src/other.cpp"],
                clone_dir=repo,
                upstream_base_sha=c_up_base,
                blocked_sha=c_blocked,
            )
            self.assertIn("Open PRs on the target branch touching overlapping files", both)
            self.assertIn("PR #32 [Ready]", both)
            self.assertIn("Recent open upstream-ancestor PRs (possible header/API prerequisites):", both)
            self.assertIn("PR #30 [Ready]", both)
            self.assertNotIn("PR #31", both)

            # Enforces max_bytes UTF-8 cap
            capped = _format_overlapping_open_prs(
                open_pr_index,
                ["src/other.cpp"],
                clone_dir=repo,
                upstream_base_sha=c_up_base,
                blocked_sha=c_blocked,
                max_bytes=120,
            )
            self.assertLessEqual(len(capped.encode("utf-8")), 120)
            self.assertTrue(capped.endswith("... [truncated]"))

    def test_normalize_pending_conflicts_and_state_roundtrip_new_blocker_fields(self) -> None:
        from bitcoin_review_bot.direct_sync import _normalize_pending_conflicts

        with tempfile.TemporaryDirectory() as tmp:
            st_path = state_file_path(Path(tmp))
            sha_main = "A" * 40
            sha_up = "b" * 40
            sha_pend_valid = ["C" * 40, "d" * 40] + [f"{i:040x}" for i in range(1, 15)]
            many_diag_files = [f"src\\file_{i:02d}.cpp" for i in range(25)] + [
                "../etc/passwd",
                "/abs/path.cpp",
                "./src/file_00.cpp",
            ]

            raw_pending = {
                sha_main: {
                    "upstream_base_sha": sha_up,
                    "pr_title": "Test PR",
                    "conflict_files": ["src/a.cpp"],
                    "reason": "compile failed",
                    "recorded_at": "2026-12-18T10:00:00Z",
                    "kind": "semantic_compile",
                    "compile_error_files": many_diag_files,
                    "blocking_prs": [True, False, -1, 0, 50, 30, 30] + list(range(100, 120)),
                    "blocking_pending_shas": ["invalid", "123"] + sha_pend_valid,
                    "blocker_summary": "x" * 350,
                    "blocker_confidence": "HIGH",
                    "blocker_analyzed_at": "2026-12-18T12:00:00Z",
                    "blocker_analysis_source": "FALLBACK",
                    "blocker_retry_after": "2026-12-18T13:00:00Z",
                    "analyzed_ancestor_prs": [True, 0, -5, 30, 10, 30],
                }
            }
            norm = _normalize_pending_conflicts(raw_pending)
            entry = norm[sha_main.lower()]
            self.assertEqual(len(entry["compile_error_files"]), 20)
            self.assertNotIn("../etc/passwd", entry["compile_error_files"])
            self.assertNotIn("/abs/path.cpp", entry["compile_error_files"])
            self.assertIn("src/file_00.cpp", entry["compile_error_files"])
            self.assertEqual(len(entry["blocking_prs"]), 10)
            self.assertEqual(entry["blocking_prs"][0], 30)
            self.assertEqual(len(entry["blocking_pending_shas"]), 10)
            self.assertEqual(entry["blocker_summary"], "x" * 300)
            self.assertEqual(entry["blocker_confidence"], "high")
            self.assertEqual(entry["blocker_analyzed_at"], "2026-12-18T12:00:00Z")
            self.assertEqual(entry["blocker_analysis_source"], "fallback")
            self.assertEqual(entry["blocker_retry_after"], "2026-12-18T13:00:00Z")
            self.assertEqual(entry["analyzed_ancestor_prs"], [10, 30])

            # blocker_retry_after MUST be stripped when blocker_analysis_source != "fallback"
            non_fb = _normalize_pending_conflicts(
                {
                    sha_main: {
                        **raw_pending[sha_main],
                        "blocker_analysis_source": "llm",
                    }
                }
            )
            self.assertNotIn("blocker_retry_after", non_fb[sha_main.lower()])

            # Save and reload round-trip including conflict_tracking_issue_hash
            save_direct_sync_state(
                st_path,
                {
                    "pending_conflicts": norm,
                    "conflict_tracking_issue_hash": "abc123hash",
                },
            )
            loaded = load_direct_sync_state(st_path)
            self.assertEqual(loaded["conflict_tracking_issue_hash"], "abc123hash")
            self.assertEqual(loaded["pending_conflicts"][sha_main.lower()], entry)

    def test_reconcile_pending_conflicts_blocker_aware_suppression_and_safety_valve(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(
                clone_dir,
                {
                    "src/unrelated.cpp": "int u = 0;\n",
                    "src/wallet/wallet.h": "int w = 0;\n",
                    "src/net/prereq.h": "int p = 0;\n",
                    "src/bench/foo.cpp": "int foo() { return 0; }\n",
                    "doc/notes.md": "v0\n",
                },
                "Base",
            )
            # Master advances on target branch:
            run_git(["checkout", "-b", "target_branch", c0], cwd=clone_dir)
            c_unrelated = _commit(clone_dir, {"src/unrelated.cpp": "int u = 1;\n"}, "Unrelated C++ change")
            c_watched_err = _commit(clone_dir, {"src/wallet/wallet.h": "int w = 1;\n"}, "Touch compile_error_file")
            c_watched_pr = _commit(clone_dir, {"src/net/prereq.h": "int p = 1;\n"}, "Touch live blocker PR file")
            c_docs_after = _commit(clone_dir, {"doc/notes.md": "v1\n"}, "Docs update after blocker cleared")

            # Upstream PR commit cleanly cherry-picks onto all target commits
            run_git(["checkout", "master"], cwd=clone_dir)
            c_up_base = _commit(clone_dir, {"doc/up.md": "up\n"}, "Upstream base")
            c_blocked = _commit(clone_dir, {"src/bench/foo.cpp": "int foo() { return 42; }\n"}, "Blocked bench PR")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
            )
            st_path = state_file_path(cfg.repository.work_dir)

            state: dict[str, Any] = {
                "conflicts": [c_blocked],
                "pending_conflicts": {
                    c_blocked: {
                        "upstream_base_sha": c_up_base,
                        "pr_title": "Bench foo PR",
                        "conflict_files": ["src/bench/foo.cpp"],
                        "compile_error_files": ["src/wallet/wallet.h"],
                        "reason": "missing wallet helper",
                        "recorded_at": "2026-12-18T00:00:00Z",
                        "kind": "semantic_compile",
                        "last_attempted_base_sha": c0,
                        "blocking_prs": [30],
                        "blocking_pending_shas": [],
                        "blocker_summary": "Waiting on #30",
                        "blocker_confidence": "high",
                        "blocker_analyzed_at": "2026-12-18T01:00:00Z",
                        "blocker_analysis_source": "llm",
                        "analyzed_ancestor_prs": [30],
                    }
                },
            }
            save_direct_sync_state(st_path, state)

            open_pr_index: dict[int, dict[str, Any]] = {
                30: {
                    "number": 30,
                    "title": "Prereq net PR",
                    "draft": False,
                    "upstream_sha": c_up_base,
                    "files": frozenset({"src/net/prereq.h"}),
                }
            }

            pipeline_calls: list[str] = []
            compile_mode = {"fail": True}

            def _pipeline(cfg_a, pr_a, **kw):  # noqa: ANN001
                pipeline_calls.append(pr_a.base_sha)
                if compile_mode["fail"]:
                    return PipelineResult(
                        pr_number=0,
                        ok=False,
                        target_compile_failed=True,
                        target_compile_error="/data/worktrees/dynamic/src/wallet/wallet.h:12: error: missing Foo\n",
                    )
                return PipelineResult(pr_number=0, ok=True, final_markdown="LGTM\nTriage: routine")

            real_run_git = run_git

            def _no_push_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(args, 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            fake_rest = mock.MagicMock()
            fake_rest._rest_request.return_value = (200, json.dumps({"number": 88, "html_url": "https://github.com/example-org/example-repo/pull/88"}))

            stdout_buf = io.StringIO()
            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_no_push_git),
                mock.patch("bitcoin_review_bot.direct_sync._find_existing_target_pr", return_value=""),
                mock.patch("bitcoin_review_bot.direct_sync._extract_upstream_pr_labels", return_value=[]),
                mock.patch("sys.stdout", stdout_buf),
            ):
                # 1. Unrelated C++ commit on master while #30 is still open -> suppressed (0 pipeline calls)
                _reconcile_pending_conflicts(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_unrelated,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=fake_rest,
                    recent_target_prs=[],
                    fork_owner="example-user",
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipeline,
                    open_pr_index=open_pr_index,
                )
                self.assertEqual(pipeline_calls, [])
                self.assertIn("skipping retry", stdout_buf.getvalue())

                # 2. Watched-file safety valve (compile_error_files): master touches src/wallet/wallet.h -> retries immediately!
                _reconcile_pending_conflicts(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_unrelated,
                    target_base_sha=c_watched_err,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=fake_rest,
                    recent_target_prs=[],
                    fork_owner="example-user",
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipeline,
                    open_pr_index=open_pr_index,
                )
                self.assertEqual(len(pipeline_calls), 1)
                # On retry failure, compile_error_files and existing blocker metadata MUST be preserved
                st_mid = load_direct_sync_state(st_path)
                mid_entry = st_mid["pending_conflicts"][c_blocked]
                self.assertEqual(mid_entry["compile_error_files"], ["src/wallet/wallet.h"])
                self.assertEqual(mid_entry["blocking_prs"], [30])
                self.assertEqual(mid_entry["blocker_summary"], "Waiting on #30")
                self.assertEqual(mid_entry["analyzed_ancestor_prs"], [30])

                # 3. Watched-file safety valve (live blocker PR files): master touches src/net/prereq.h -> retries immediately!
                _reconcile_pending_conflicts(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_watched_err,
                    target_base_sha=c_watched_pr,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=fake_rest,
                    recent_target_prs=[],
                    fork_owner="example-user",
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipeline,
                    open_pr_index=open_pr_index,
                )
                self.assertEqual(len(pipeline_calls), 2)

                # 4. Blocker PR #30 closes (removed from open_pr_index) + docs advance -> retries immediately & unblocks!
                compile_mode["fail"] = False
                _, _, _, _, changed_unblocked = _reconcile_pending_conflicts(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_watched_pr,
                    target_base_sha=c_docs_after,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=fake_rest,
                    recent_target_prs=[],
                    fork_owner="example-user",
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipeline,
                    open_pr_index={},
                )
                self.assertTrue(changed_unblocked)
                self.assertEqual(len(pipeline_calls), 3)
                self.assertEqual(load_direct_sync_state(st_path)["pending_conflicts"], {})

    def test_audit_pending_conflicts_lifecycle_caps_cooldown_and_cycle_integration(self) -> None:
        from dataclasses import replace as dc_replace
        from datetime import timedelta
        from bitcoin_review_bot.backends.base import ReviewerBackend
        from bitcoin_review_bot.direct_sync import _audit_pending_conflicts
        from bitcoin_review_bot.models import PreflightResult, StageRequest, StageResult

        class _FakeAuditor(ReviewerBackend):
            def __init__(self) -> None:
                super().__init__("agy_cli")
                self.credit_ok = True
                self.next_prs: list[int] = [30]
                self.calls: list[StageRequest] = []
                self.credit_calls = 0

            def check_credits(self, *, force: bool = False) -> PreflightResult:
                self.credit_calls += 1
                if not self.credit_ok:
                    return PreflightResult(backend_name="agy_cli", ok=False, reason="low quota")
                return PreflightResult(backend_name="agy_cli", ok=True, summary="ok")

            def run_stage(self, request: StageRequest) -> StageResult:
                self.calls.append(request)
                return StageResult(
                    stage_name=request.stage_name,
                    backend_name="agy_cli",
                    model="fake",
                    body=json.dumps(
                        {
                            "blocking_prs": self.next_prs,
                            "blocking_pending_shas": [],
                            "summary": "Blocked by ancestor PR" if self.next_prs else "No open blocker found",
                            "confidence": "high" if self.next_prs else "low",
                        }
                    ),
                    usage=TokenUsage(prompt=10, completion=5, total=15),
                    elapsed_s=0.1,
                    rounds_used=1,
                    help_wanted=False,
                    ok=True,
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.h": "int a();\n"}, "Base")
            c_pr30 = _commit(clone_dir, {"src/a.h": "int a();\nint b();\n"}, "PR 30")
            c_pr35 = _commit(clone_dir, {"src/c.h": "int c();\n"}, "PR 35")
            c_up_base = _commit(clone_dir, {"doc/up.md": "up\n"}, "Up base")
            c_blocked_a = _commit(clone_dir, {"src/a.cpp": "int x() { return b(); }\n"}, "Blocked A")
            c_blocked_b = _commit(clone_dir, {"src/b.cpp": "int y() { return b(); }\n"}, "Blocked B")
            c_desc = _commit(clone_dir, {"src/a.cpp": "int x() { return 2; }\n"}, "Future PR 40")
            run_git(["update-ref", "refs/remotes/upstream/master", c_up_base], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            cfg = dc_replace(
                base_cfg,
                pipeline=dc_replace(
                    base_cfg.pipeline,
                    conflict_auditor="agy_cli",
                    conflict_audit_max_per_cycle=1,
                ),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            state: dict[str, Any] = {
                "pending_conflicts": {
                    c_blocked_a: {
                        "upstream_base_sha": c_up_base,
                        "pr_title": "Blocked A",
                        "conflict_files": ["src/a.h"],
                        "reason": "missing b",
                        "recorded_at": "2026-12-18T00:00:00Z",
                    },
                    c_blocked_b: {
                        "upstream_base_sha": c_up_base,
                        "pr_title": "Blocked B",
                        "conflict_files": ["src/a.h"],
                        "reason": "missing b",
                        "recorded_at": "2026-12-18T00:01:00Z",
                    },
                }
            }
            save_direct_sync_state(st_path, state)

            open_pr_index: dict[int, dict[str, Any]] = {
                30: {
                    "number": 30,
                    "title": "Prereq #30",
                    "draft": False,
                    "upstream_sha": c_pr30,
                    "files": frozenset({"src/a.h"}),
                }
            }
            auditor = _FakeAuditor()

            with mock.patch("sys.stdout", io.StringIO()):
                # 1. Cycle 1: max_per_cycle=1 -> audits c_blocked_a only; c_blocked_b keeps blocker_analyzed_at unset
                changed1 = _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertTrue(changed1)
                self.assertEqual(len(auditor.calls), 1)
                st1 = load_direct_sync_state(st_path)
                self.assertEqual(st1["pending_conflicts"][c_blocked_a]["blocking_prs"], [30])
                self.assertEqual(st1["pending_conflicts"][c_blocked_a]["analyzed_ancestor_prs"], [30])
                self.assertNotIn("blocker_analyzed_at", st1["pending_conflicts"][c_blocked_b])

                # 2. Cycle 2: audits deferred c_blocked_b; does not re-audit c_blocked_a
                changed2 = _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertTrue(changed2)
                self.assertEqual(len(auditor.calls), 2)
                self.assertIn("blocker_analyzed_at", state["pending_conflicts"][c_blocked_b])

                # 3. Steady cycle + future descendant PR #40 opening -> 0 LLM calls
                open_pr_index[40] = {
                    "number": 40,
                    "title": "Future descendant PR #40",
                    "draft": False,
                    "upstream_sha": c_desc,
                    "files": frozenset({"src/a.h"}),
                }
                changed3 = _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertFalse(changed3)
                self.assertEqual(len(auditor.calls), 2)

                # 4. Listed blocker #30 closes -> triggers re-audit (1 entry per cycle cap)
                open_pr_index.pop(30)
                auditor.next_prs = []
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(len(auditor.calls), 3)
                self.assertEqual(state["pending_conflicts"][c_blocked_a]["blocking_prs"], [])
                self.assertEqual(state["pending_conflicts"][c_blocked_a]["analyzed_ancestor_prs"], [])

                # Run once more so c_blocked_b also clears #30
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(len(auditor.calls), 4)

                # 5. Trigger 3: blocking_prs is empty and new ancestor PR #35 appears -> re-audits c_blocked_a
                open_pr_index[35] = {
                    "number": 35,
                    "title": "New ancestor PR #35",
                    "draft": False,
                    "upstream_sha": c_pr35,
                    "files": frozenset({"src/c.h"}),
                }
                auditor.next_prs = [35]
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(len(auditor.calls), 5)
                self.assertEqual(state["pending_conflicts"][c_blocked_a]["blocking_prs"], [35])

                # 6. Fallback cooldown: check_credits fails on c_blocked_b -> fallback + 60m retry_after
                auditor.credit_ok = False
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(state["pending_conflicts"][c_blocked_b]["blocker_analysis_source"], "fallback")
                self.assertIn("blocker_retry_after", state["pending_conflicts"][c_blocked_b])
                credits_before_cooldown = auditor.credit_calls

                # During cooldown, even a new ancestor PR (trigger 3) MUST NOT call check_credits/LLM
                auditor.credit_ok = True
                open_pr_index[36] = {
                    "number": 36,
                    "title": "Another ancestor PR #36",
                    "draft": False,
                    "upstream_sha": c_pr30,
                    "files": frozenset({"src/a.h"}),
                }
                state["pending_conflicts"][c_blocked_b]["blocking_prs"] = []
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(auditor.credit_calls, credits_before_cooldown)

                # Once blocker_retry_after expires, trigger 4 runs LLM again
                past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
                state["pending_conflicts"][c_blocked_b]["blocker_retry_after"] = past_iso
                auditor.next_prs = [35]
                _audit_pending_conflicts(
                    cfg,
                    target_base_sha=c0,
                    state=state,
                    state_path=st_path,
                    open_pr_index=open_pr_index,
                    dry_run=False,
                    secrets=(),
                    auditor_backend_override=auditor,
                )
                self.assertEqual(auditor.credit_calls, credits_before_cooldown + 1)
                self.assertEqual(state["pending_conflicts"][c_blocked_b]["blocker_analysis_source"], "llm")
                self.assertNotIn("blocker_retry_after", state["pending_conflicts"][c_blocked_b])

                # 7. run_direct_sync_cycle integration: idle upstream + same target_base still backfills & updates issue when not dry_run
                cfg_idle = dc_replace(
                    cfg,
                    direct_sync=dc_replace(cfg.direct_sync, review_target_prs=False),
                )
                save_direct_sync_state(
                    st_path,
                    {
                        "last_seen_sha": c_up_base,
                        "last_target_base_sha": c0,
                        "conflicts": [c_blocked_a],
                        "pending_conflicts": {
                            c_blocked_a: {
                                "upstream_base_sha": c_up_base,
                                "pr_title": "Blocked A",
                                "conflict_files": ["src/a.h"],
                                "reason": "missing b",
                                "recorded_at": "2026-12-18T00:00:00Z",
                            }
                        },
                    },
                )
                auditor_idle = _FakeAuditor()
                auditor_idle.next_prs = [35]
                issue_posts: list[dict[str, Any]] = []

                def _idle_rest(method: str, path: str, token: str, **kw: Any) -> tuple[int, str]:
                    if method == "GET" and "/pulls?" in path:
                        return 200, json.dumps(
                            [
                                {
                                    "number": 35,
                                    "state": "open",
                                    "draft": False,
                                    "title": "New ancestor PR #35",
                                    "base": {"ref": "master"},
                                    "head": {"ref": "mirror/pr-35", "sha": "5" * 40},
                                    "body": f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_pr35}",
                                }
                            ]
                        )
                    if method == "GET" and "/pulls/35/files" in path:
                        return 200, json.dumps([{"filename": "src/c.h"}])
                    if method == "GET" and "/issues?" in path:
                        return 200, "[]"
                    if method == "POST" and path.endswith("/issues"):
                        issue_posts.append(dict(kw.get("payload") or {}))
                        return 201, json.dumps({"number": 55, "user": {"id": 1, "type": "Bot"}})
                    return 200, "[]"

                with (
                    mock.patch("bitcoin_review_bot.direct_sync.resolve_secret", return_value="ghp_test"),
                    mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up_base, c0)),
                    mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                    mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                    mock.patch.object(GitHubClient, "_rest_request", side_effect=_idle_rest),
                ):
                    # dry_run=True exits early without auditing
                    ok_dry = run_direct_sync_cycle(cfg_idle, dry_run=True, auditor_backend_override=auditor_idle)
                    self.assertTrue(ok_dry)
                    self.assertEqual(len(auditor_idle.calls), 0)
                    self.assertEqual(len(issue_posts), 0)

                    # dry_run=False runs _audit_pending_conflicts + _sync_conflict_tracking_issue
                    ok_live = run_direct_sync_cycle(cfg_idle, dry_run=False, auditor_backend_override=auditor_idle)
                    self.assertTrue(ok_live)
                    self.assertEqual(len(auditor_idle.calls), 1)
                    self.assertEqual(len(issue_posts), 1)
                    self.assertIn("- Blocked by: #35", issue_posts[0]["body"])
                    st_idle = load_direct_sync_state(st_path)
                    self.assertEqual(st_idle["pending_conflicts"][c_blocked_a]["blocking_prs"], [35])
                    self.assertTrue(st_idle["conflict_tracking_issue_hash"])

    def test_conflict_tracking_issue_formatting_hash_dedup_and_discord_items(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _compute_conflict_tracking_issue_hash,
            _format_conflict_tracking_issue_body,
            _format_rolling_issue_discord_items,
            _sync_conflict_tracking_issue,
        )

        sha_a = "a" * 40
        sha_b = "b" * 40
        long_title = "Merge bitcoin/bitcoin#37999: " + ("very_long_component_name_" * 10)
        pending_map = {
            sha_a: {
                "upstream_base_sha": "0" * 40,
                "pr_title": long_title,
                "conflict_files": ["src/bench/foo.cpp"],
                "reason": "missing symbol",
                "recorded_at": "2026-12-18T00:00:00Z",
                "kind": "semantic_compile",
                "blocking_prs": [30, 99],
                "blocking_pending_shas": [sha_b],
                "blocker_summary": "Needs #30 and bitcoin/bitcoin#36895 from @alice in src/net.h.",
            },
            sha_b: {
                "upstream_base_sha": "0" * 40,
                "pr_title": "Earlier pending PR #12",
                "conflict_files": ["src/net.h"],
                "reason": "textual conflict",
                "recorded_at": "2026-12-18T00:00:00Z",
                "blocking_prs": [],
                "blocking_pending_shas": [],
            },
        }
        open_pr_index = {
            30: {
                "number": 30,
                "title": "Add `NetHelper` for #12",
                "draft": False,
                "files": frozenset({"src/net.h"}),
            }
        }

        body_base1 = _format_conflict_tracking_issue_body(
            pending_map,
            target_repo="example-org/example-repo",
            target_base="master",
            target_base_sha="111111111111" + "0" * 28,
            open_pr_index=open_pr_index,
        )
        body_base2 = _format_conflict_tracking_issue_body(
            pending_map,
            target_repo="example-org/example-repo",
            target_base="master",
            target_base_sha="222222222222" + "0" * 28,
            open_pr_index=open_pr_index,
        )
        # Closed PR #99 must not appear; live #30 and pending sha_b appear with clickable local #30
        self.assertIn(
            "- Blocked by: #30 (`Add 'NetHelper' for '#12'`), pending conflict `bbbbbbbbbbbb` (`Earlier pending PR '#12'`)",
            body_base1,
        )
        self.assertNotIn("#99", body_base1)
        self.assertIn("- Analysis: Needs `#30` and `bitcoin/bitcoin#36895` from `@alice` in src/net.h.", body_base1)

        # Semantic hash ignores volatile target_base_sha[:12] header line
        h1 = _compute_conflict_tracking_issue_hash(body_base1, is_open=True)
        h2 = _compute_conflict_tracking_issue_hash(body_base2, is_open=True)
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, _compute_conflict_tracking_issue_hash(body_base1, is_open=False))

        # Discord rolling items: [blocked by ...] never clipped by 180-char slice
        discord_items = _format_rolling_issue_discord_items(pending_map, open_pr_index)
        self.assertEqual(len(discord_items), 2)
        self.assertLessEqual(len(discord_items[0]), 180)
        self.assertTrue(discord_items[0].endswith(f"[blocked by #30, pending {sha_b[:12]}]"))
        self.assertEqual(discord_items[0].count("`") % 2, 0)
        self.assertNotIn("#99", discord_items[0])

        # _sync_conflict_tracking_issue skips redundant PATCH + Discord notification when hash matches
        with tempfile.TemporaryDirectory() as tmp:
            st_path = state_file_path(Path(tmp))
            state: dict[str, Any] = {
                "pending_conflicts": pending_map,
                "conflict_tracking_issue_number": 55,
                "conflict_tracking_issue_hash": "",
            }
            patch_calls: list[dict[str, Any]] = []
            webhook_calls: list[tuple[str, dict[str, Any]]] = []

            class _FakeRest:
                def _rest_request(self, method: str, path: str, token: str, **kw: Any) -> tuple[int, str]:
                    if method == "PATCH":
                        patch_calls.append(dict(kw.get("payload") or {}))
                        return 200, json.dumps({"number": 55})
                    return 200, "{}"

            notifier = DiscordWebhookNotifier(
                "https://discord.com/api/webhooks/1/test",
                http_post_fn=lambda url, body, **kw: (webhook_calls.append((url, json.loads(body.decode("utf-8")))), 204)[1],
                sleep_fn=lambda _: None,
            )
            ds = DirectSyncConfig(
                target_repo="example-org/example-repo",
                app_client_id="Iv23liTest",
                app_private_key_path=Path(tmp) / "app.pem",
                fork_repo="example-user/fork",
            )

            _sync_conflict_tracking_issue(
                ds,
                read_token="ghp_tok",
                get_app_token=lambda: "ghs_tok",
                rest_client=_FakeRest(),  # type: ignore[arg-type]
                state=state,
                state_path=st_path,
                target_base_sha="111111111111" + "0" * 28,
                secrets=(),
                notifier=notifier,
                open_pr_index=open_pr_index,
            )
            self.assertEqual(len(patch_calls), 1)
            self.assertEqual(len(webhook_calls), 1)
            self.assertEqual(state["conflict_tracking_issue_hash"], h1)
            desc = str(webhook_calls[0][1].get("content") or "")
            self.assertIn(f"[blocked by #30, pending {sha_b[:12]}]", desc)

            # Second call with different target_base_sha[:12] but identical semantic entries -> 0 PATCH, 0 webhook!
            _sync_conflict_tracking_issue(
                ds,
                read_token="ghp_tok",
                get_app_token=lambda: "ghs_tok",
                rest_client=_FakeRest(),  # type: ignore[arg-type]
                state=state,
                state_path=st_path,
                target_base_sha="222222222222" + "0" * 28,
                secrets=(),
                notifier=notifier,
                open_pr_index=open_pr_index,
            )
            self.assertEqual(len(patch_calls), 1)
            self.assertEqual(len(webhook_calls), 1)

    def test_discord_leading_long_backtick_span_and_reason_truncation_backtick_balance(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _format_conflict_tracking_issue_body,
            _format_rolling_issue_discord_items,
        )

        sha_a = "a" * 40
        sha_b = "b" * 40
        long_leading_backtick_title = "`" + ("very_long_code_span_" * 10) + "`"
        open_pr_index = {
            n: {"number": n, "title": f"PR {n}", "draft": False, "files": frozenset({"src/a.h"})}
            for n in (10, 20, 30, 40)
        }
        pending_map = {
            sha_a: {
                "upstream_base_sha": "0" * 40,
                "pr_title": long_leading_backtick_title,
                "conflict_files": ["src/a.cpp"],
                "reason": ("x" * 440) + " `unclosed_backtick_in_reason_beyond_447` #36895",
                "recorded_at": "2026-12-18T00:00:00Z",
                "blocking_prs": [10, 20, 30, 40],
                "blocking_pending_shas": [],
            },
            sha_b: {
                "upstream_base_sha": "0" * 40,
                "pr_title": "Ref check",
                "conflict_files": ["src/b.cpp"],
                "reason": ("x" * 410) + " #36895 " + ("y" * 20) + " `unclosed_backtick_in_reason_beyond_447`",
                "recorded_at": "2026-12-18T00:00:00Z",
                "blocking_prs": [],
                "blocking_pending_shas": [],
            },
        }

        items = _format_rolling_issue_discord_items({sha_a: pending_map[sha_a]}, open_pr_index)
        self.assertEqual(len(items), 1)
        self.assertLessEqual(len(items[0]), 180)
        self.assertTrue(items[0].endswith("[blocked by #10, #20, #30]"))
        self.assertEqual(items[0].count("`") % 2, 0)

        body = _format_conflict_tracking_issue_body(
            pending_map,
            target_repo="example-org/example-repo",
            target_base="master",
            target_base_sha="1" * 40,
            open_pr_index=open_pr_index,
        )
        reason_lines = [ln for ln in body.splitlines() if ln.startswith("- Reason: ")]
        self.assertEqual(len(reason_lines), 2)
        for rline in reason_lines:
            self.assertEqual(rline.count("`") % 2, 0, msg=f"Unbalanced backticks in {rline!r}")
        self.assertIn("`#36895`", reason_lines[1])

    def test_format_compact_overlap_line_ranking_ancestors_cap_and_local_refs(self) -> None:
        from bitcoin_review_bot.direct_sync import format_compact_overlap_line

        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp) / "clone"
            _init_repo(clone_dir, {"README.md": "init\n"}, "base")
            c_anc = _commit(clone_dir, {"src/net.h": "struct Net {};\n"}, "ancestor PR #43")
            c_up_base = _commit(clone_dir, {"src/other.cpp": "int o = 1;\n"}, "upstream base")
            c_blocked = _commit(clone_dir, {"src/init.cpp": "int i = 1;\n"}, "blocked")

            open_pr_index = {
                43: {
                    "number": 43,
                    "title": "Ancestor PR bitcoin/bitcoin#99999",
                    "upstream_sha": c_anc,
                    "files": frozenset({"src/net.h"}),
                },
                58: {
                    "number": 58,
                    "title": "Init & util refactor",
                    "files": frozenset({"src/init.cpp", "src/util.cpp", "src/tx.cpp"}),
                },
                61: {
                    "number": 61,
                    "title": "Two file overlap",
                    "files": frozenset({"src/init.cpp", "src/util.cpp"}),
                },
                72: {
                    "number": 72,
                    "title": "One file overlap",
                    "files": frozenset({"src/init.cpp"}),
                },
                80: {
                    "number": 80,
                    "title": "Self PR",
                    "files": frozenset({"src/init.cpp", "src/net.h", "src/util.cpp", "src/tx.cpp"}),
                },
            }

            line = format_compact_overlap_line(
                open_pr_index,
                ["src/net.h", "src/init.cpp", "src/util.cpp", "src/tx.cpp"],
                clone_dir=clone_dir,
                upstream_base_sha=c_up_base,
                blocked_sha=c_blocked,
                exclude_pr_number=80,
                max_prs=3,
            )
            # Ancestor PR #43 ranks first, then #58 (+2 files), then #61 (+1 file), capped at 3 (+1 more)
            self.assertEqual(
                line,
                "#43 (`src/net.h`), #58 (`src/init.cpp`, +2 files), #61 (`src/init.cpp`, +1 file) (+1 more)",
            )
            self.assertNotIn("bitcoin/bitcoin#", line)
            self.assertNotIn("#80", line)
            self.assertNotIn("#72", line)

            # Without ancestor lookup, ranks strictly by overlap count descending, then PR number asc
            simple = format_compact_overlap_line(
                open_pr_index,
                ["src/net.h", "src/init.cpp", "src/util.cpp", "src/tx.cpp"],
                exclude_pr_number=80,
                max_prs=2,
            )
            self.assertEqual(
                simple,
                "#58 (`src/init.cpp`, +2 files), #61 (`src/init.cpp`, +1 file) (+2 more)",
            )

            # Empty when no overlaps (even when ancestor PRs exist on upstream_base_sha)
            self.assertEqual(
                format_compact_overlap_line(open_pr_index, ["doc/unrelated.md"]),
                "",
            )
            self.assertEqual(
                format_compact_overlap_line(
                    open_pr_index,
                    ["depends/README.md", "share/qt/Info.plist.in"],
                    clone_dir=clone_dir,
                    upstream_base_sha=c_up_base,
                    blocked_sha=c_blocked,
                ),
                "",
            )

    def test_inspect_existing_comments_out_latest_body_and_prior_comment_fetch_rules(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _fetch_prior_review_body_by_id,
            _inspect_existing_target_pr_review_comments,
            _safe_pin_reviewed_pr_refs,
            _safe_prune_closed_reviewed_pr_refs,
            _safe_read_reviewed_pr_refs,
        )

        # 1. Fail-open ref wrappers when .git is missing
        with tempfile.TemporaryDirectory() as tmp:
            no_git = Path(tmp) / "empty"
            no_git.mkdir()
            self.assertFalse(_safe_pin_reviewed_pr_refs(no_git, 11, "a" * 40, base_sha="b" * 40))
            self.assertEqual(_safe_read_reviewed_pr_refs(no_git, 11), {"head": None, "base": None})
            self.assertEqual(_safe_prune_closed_reviewed_pr_refs(no_git, {11}), 0)

        # 2. _inspect_existing_target_pr_review_comments returns 3-tuple and populates out_latest_body
        old_sha = "1" * 40
        new_sha = "2" * 40
        rest = mock.MagicMock()
        rest._rest_request.return_value = (
            200,
            json.dumps(
                [
                    {
                        "id": 10,
                        "user": {"id": 42, "login": "my-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-superseded -->\n<details><summary>old</summary>\n<!-- review-bot-review pr=12 head={old_sha[:12]} -->\nOld collapsed\n</details>",
                    },
                    {
                        "id": 20,
                        "user": {"id": 42, "login": "my-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-review pr=12 head={old_sha[:12]} -->\nLatest uncollapsed review body",
                    },
                ]
            ),
        )
        captured_bodies: list[str] = []
        already, has_any, cid = _inspect_existing_target_pr_review_comments(
            rest,
            "tok",
            "org/repo",
            12,
            new_sha,
            expected_bot_user_id=42,
            out_latest_body=captured_bodies,
        )
        self.assertFalse(already)
        self.assertTrue(has_any)
        self.assertIsNone(cid)
        self.assertEqual(len(captured_bodies), 1)
        self.assertIn("Latest uncollapsed review body", captured_bodies[0])
        self.assertEqual(rest._rest_request.call_count, 1)

        # 3. _fetch_prior_review_body_by_id makes ZERO API calls when comment_id is None
        rest_fetch = mock.MagicMock()
        self.assertEqual(_fetch_prior_review_body_by_id(rest_fetch, "tok", "org/repo", None), "")
        self.assertEqual(_fetch_prior_review_body_by_id(rest_fetch, "tok", "org/repo", 0), "")
        rest_fetch._rest_request.assert_not_called()

        rest_fetch._rest_request.return_value = (200, json.dumps({"id": 20, "body": "Prior comment body"}))
        self.assertEqual(_fetch_prior_review_body_by_id(rest_fetch, "tok", "org/repo", 20), "Prior comment body")
        rest_fetch._rest_request.assert_called_once_with(
            "GET",
            "/repos/org/repo/issues/comments/20",
            "tok",
            retry=False,
            accept_statuses=frozenset({404}),
        )

    def test_direct_sync_wires_re_review_delta_refs_pruning_and_overlap_across_p0_p1_p2(self) -> None:
        from bitcoin_review_bot.git_ops import pin_reviewed_pr_refs, read_reviewed_pr_refs

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work_dir = root / "work"
            clone_dir = root / "clone"
            pem_path = root / "app.pem"
            work_dir.mkdir()
            pem_path.write_text("dummy-pem", encoding="utf-8")

            c0 = _init_repo(clone_dir, {"src/net.h": "int a = 0;\n"}, "base")
            c_up = _commit(clone_dir, {"src/net.h": "int a = 1;\n"}, "Merge #700: update net")
            c_p2_v1 = _commit(clone_dir, {"src/net.h": "int a = 2;\n"}, "PR 11 v1")
            c_p2_v2 = _commit(clone_dir, {"src/net.h": "int a = 3;\n"}, "PR 11 v2")
            run_git(["update-ref", "refs/remotes/upstream/master", c0], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            # Pin a stale closed PR ref #999 to verify dry_run skips pruning and live run prunes it
            self.assertTrue(pin_reviewed_pr_refs(clone_dir, 999, c0, base_sha=c0))

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-repo.git",
                pem_path=pem_path,
            )
            from dataclasses import replace

            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            cfg = replace(
                cfg,
                direct_sync=replace(
                    cfg.direct_sync,
                    review_target_prs=True,
                    trusted_authors=("trusted_dev",),
                ),
            )
            st_path = state_file_path(work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c0,
                    "last_target_base_sha": c0,
                    "pr_reviews": {
                        "11": {
                            "count": 1,
                            "last_head_sha": c_p2_v1,
                            "last_comment_id": 501,
                        }
                    },
                },
            )
            # Pin v1 ref for PR #11 so range-diff / diff works on re-review
            self.assertTrue(pin_reviewed_pr_refs(clone_dir, 11, c_p2_v1, base_sha=c0))

            env = {
                "GH_TOKEN": "ghp_test_token",
                "GITHUB_TOKEN": "ghp_test_token",
                "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1",
            }
            target_prs = [
                {
                    "number": 11,
                    "state": "open",
                    "draft": False,
                    "title": "Trusted PR #11",
                    "html_url": "https://github.com/example-org/example-repo/pull/11",
                    "user": {"login": "trusted_dev", "type": "User"},
                    "labels": [],
                    "head": {"ref": "feat-11", "sha": c_p2_v2},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
                {
                    "number": 43,
                    "state": "open",
                    "draft": False,
                    "title": "Overlapping open PR #43",
                    "html_url": "https://github.com/example-org/example-repo/pull/43",
                    "user": {"login": "other", "type": "User"},
                    "labels": [],
                    "head": {"ref": "feat-43", "sha": c_p2_v1},
                    "base": {"ref": "master", "sha": c0},
                    "body": "",
                },
            ]
            captured_calls: list[dict[str, Any]] = []
            posted_pr_bodies: list[str] = []

            def _fake_pipeline(cfg_in, pr_in, **kwargs):
                captured_calls.append(
                    {
                        "pr_number": pr_in.number,
                        "previous_review_delta": kwargs.get("previous_review_delta", ""),
                        "overlap_summary": kwargs.get("overlap_summary", ""),
                    }
                )
                return PipelineResult(
                    pr_number=pr_in.number,
                    final_markdown=(
                        "> **Risk:** Low | **Triage:** `routine`\n"
                        "> **Findings:** Clean.\n\n"
                        "## Summary\n- OK\n\nTriage: routine"
                    ),
                    help_wanted=False,
                    degraded=False,
                    ok=True,
                )

            def _fake_rest(method: str, path: str, token: str, **kw: Any) -> tuple[int, str]:
                if method == "GET" and "/pulls?" in path:
                    if "head=" in path:
                        return 200, "[]"
                    return 200, json.dumps(target_prs)
                if method == "GET" and "/pulls/11/files" in path:
                    return 200, json.dumps([{"filename": "src/net.h"}])
                if method == "GET" and "/pulls/43/files" in path:
                    return 200, json.dumps([{"filename": "src/net.h"}])
                if method == "GET" and path.endswith("/issues/comments/501"):
                    return 200, json.dumps(
                        {
                            "id": 501,
                            "body": "<!-- review-bot-review pr=11 head=1111111 -->\n- **`[Risk]`** Old check in `src/net.h:1`.",
                        }
                    )
                if method == "GET" and path.endswith("/issues/comments/602"):
                    return 200, json.dumps(
                        {
                            "id": 602,
                            "body": "<!-- review-bot-review pr=11 head=2222222 -->\n- **`[Nit]`** P2 review body.",
                        }
                    )
                if method == "GET" and "/check-runs" in path:
                    return 404, "{}"
                if method == "POST" and path.endswith("/pulls"):
                    posted_pr_bodies.append(str((kw.get("payload") or {}).get("body") or ""))
                    return 201, json.dumps(
                        {"number": 77, "html_url": "https://github.com/example-org/example-repo/pull/77"}
                    )
                if method == "POST" and "/comments" in path:
                    return 201, json.dumps({"id": 602, "user": {"id": 9, "type": "Bot"}})
                if method == "GET" and "/pulls/11" in path:
                    return 200, json.dumps(target_prs[0])
                if method == "GET" and "/labels/" in path:
                    return 200, "{}"
                if method == "GET" and "/commits/" in path:
                    return 404, "{}"
                return 200, "[]"

            # 1. dry_run=True MUST NOT prune refs/audit-reviewed/pr-999
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_dry = run_direct_sync_cycle(cfg, dry_run=True, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok_dry)
            self.assertEqual(read_reviewed_pr_refs(clone_dir, 999)["head"], c0)

            # 2. Live cycle: P1 opens PR #77 + P2 re-reviews PR #11; prunes #999, pins #77 and updates #11
            run_git(["update-ref", "refs/remotes/upstream/master", c_up], cwd=clone_dir)
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", return_value=(c0, c_p2_v2)),
                mock.patch("bitcoin_review_bot.direct_sync._prepare_mirror_commit", return_value=("fast_path", c_up, "", "")),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", wraps=run_git) as wrapped_git,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                # Avoid real git push in _publish_branch_and_pr
                def _git_side_effect(args, *, cwd, timeout_s=120.0, env=None, check=True):
                    if args and args[0] == "push":
                        return subprocess.CompletedProcess(["git", *args], 0, "", "")
                    return run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

                wrapped_git.side_effect = _git_side_effect
                ok_live = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)

            self.assertTrue(ok_live)
            # Closed PR #999 ref was pruned
            self.assertEqual(read_reviewed_pr_refs(clone_dir, 999), {"head": None, "base": None})
            # P1 pinned PR #77 and P2 updated PR #11
            self.assertEqual(read_reviewed_pr_refs(clone_dir, 77), {"head": c_up, "base": c0})
            self.assertEqual(read_reviewed_pr_refs(clone_dir, 11), {"head": c_p2_v2, "base": c0})
            # P1 PR description never edited with overlap callout
            self.assertTrue(posted_pr_bodies)
            self.assertNotIn("**Overlaps:**", posted_pr_bodies[0])

            # Verify P1 (index 0) and P2 (index 1) pipeline args
            self.assertEqual(len(captured_calls), 2)
            p1_call, p2_call = captured_calls[0], captured_calls[1]
            self.assertEqual(p1_call["previous_review_delta"], "")
            self.assertIn("#43 (`src/net.h`)", p1_call["overlap_summary"])
            self.assertIn("#11 (`src/net.h`)", p1_call["overlap_summary"])
            self.assertEqual(p2_call["pr_number"], 11)
            self.assertEqual(p2_call["overlap_summary"], "#43 (`src/net.h`)")
            self.assertIn("Old check in `src/net.h:1`.", p2_call["previous_review_delta"])
            self.assertIn("git range-diff", p2_call["previous_review_delta"])

            # 3. P0 manual-rereview wires previous_review_delta & overlap_summary and updates refs
            captured_calls.clear()
            enqueue_manual_rereview(work_dir, 11, allow_dynamic=False, collapse_prior=True)
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync._checkout_target_pr_for_review", return_value=(c0, c_p2_v2)),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_fake_rest),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_p0 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok_p0)
            self.assertEqual(len(captured_calls), 1)
            self.assertEqual(captured_calls[0]["pr_number"], 11)
            self.assertEqual(captured_calls[0]["overlap_summary"], "#43 (`src/net.h`)")
            self.assertIn("No code changes since previously reviewed commit", captured_calls[0]["previous_review_delta"])

    def test_auto_resolved_backfill_recovers_and_drops_when_base_already_advanced(self) -> None:
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(
                clone_dir,
                {
                    "src/fuzz.cpp": "int f() {\n    return 0;\n}\n",
                    "src/still.cpp": "int s() {\n    return 0;\n}\n",
                },
                "base",
            )
            # Upstream branch: prereq for #56 -> PR #56 -> prereq for #54 -> PR #54
            c_prereq_56 = _commit(clone_dir, {"src/fuzz.cpp": "int f() {\n    return 1;\n}\n"}, "Merge #10: prereq 56")
            c_pr_56 = _commit(clone_dir, {"src/fuzz.cpp": "int f() {\n    return 2;\n}\n"}, "Merge #35911: PR 56")
            c_prereq_54 = _commit(clone_dir, {"src/still.cpp": "int s() {\n    return 1;\n}\n"}, "Merge #11: prereq 54")
            c_pr_54 = _commit(clone_dir, {"src/still.cpp": "int s() {\n    return 2;\n}\n"}, "Merge #36997: PR 54")
            run_git(["update-ref", "refs/remotes/upstream/master", c_pr_54], cwd=clone_dir)

            # Target master has ALREADY advanced to c_prereq_56 (PR #56 now clean, PR #54 still conflicts)
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            # State already at last_target_base_sha == c_prereq_56, with BOTH #56 and #54 missing!
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c_pr_54,
                    "last_target_base_sha": c_prereq_56,
                    "auto_resolved_prs": {},
                    "bot_user_id": 555,
                    "bot_login": "review-bot[bot]",
                },
            )

            bot_sha_56 = "1" * 40
            bot_sha_54 = "2" * 40
            pr56_obj: dict[str, Any] = {
                "number": 56,
                "state": "open",
                "draft": True,
                "node_id": "PR_NODE_56",
                "title": "[Review] Merge upstream PR 35911",
                "html_url": "https://github.com/example-org/example-repo/pull/56",
                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                "base": {"ref": "master", "sha": c_prereq_56},  # REST API moves base.sha to current master!
                "head": {
                    "ref": f"audit/pr-{c_pr_56[:12]}",  # legacy branch prefix differs from ds.branch_prefix
                    "sha": bot_sha_56,
                    "repo": {"full_name": "example-user/example-workflow"},
                },
                "body": (
                    f"> ⚠️ **Draft PR (auto-resolved merge conflict):** Clean cherry-pick onto "
                    f"`example-org/example-repo:master` (`{c0[:12]}`) conflicted in `src/fuzz.cpp`. "
                    "Hunk-only AI conflict resolution was applied and audited below.\n\n"
                    f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_pr_56}\n"
                ),
            }
            pr54_obj: dict[str, Any] = {
                "number": 54,
                "state": "open",
                "draft": True,
                "node_id": "PR_NODE_54",
                "title": "[Review] Merge upstream PR 36997",
                "html_url": "https://github.com/example-org/example-repo/pull/54",
                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                "base": {"ref": "master", "sha": c_prereq_56},
                "head": {
                    "ref": f"mirror/pr-{c_pr_54[:12]}",
                    "sha": bot_sha_54,
                    "repo": {"full_name": "example-user/example-workflow"},
                },
                "body": (
                    f"> ⚠️ **Draft PR (auto-resolved merge conflict):** 1 commit auto-resolved in `src/still.cpp` "
                    f"against `example-org/example-repo:master` (`{c0[:12]}`) via hunk-only AI conflict resolution.\n\n"
                    f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_pr_54}\n"
                ),
            }
            comments_by_pr: dict[int, list[dict[str, Any]]] = {
                56: [
                    {
                        "id": 7771,
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/56",
                        "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-review pr=56 head={bot_sha_56[:12]} -->\nInitial Draft 56 review",
                    }
                ],
                54: [
                    {
                        "id": 7772,
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/54",
                        "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                        "body": f"<!-- review-bot-review pr=54 head={bot_sha_54[:12]} -->\nInitial Draft 54 review",
                    }
                ],
            }
            comments_by_id: dict[int, dict[str, Any]] = {
                7771: comments_by_pr[56][0],
                7772: comments_by_pr[54][0],
            }
            rest_calls: list[tuple[str, str]] = []
            push_calls: list[list[str]] = []
            pipeline_calls: list[int] = []
            next_cid = [8000]

            def _fake_rest(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                rest_calls.append((method, path))
                if method == "GET" and "/pulls?" in path:
                    return 200, json.dumps([pr56_obj, pr54_obj])
                if method == "GET" and path.endswith("/pulls/56"):
                    return 200, json.dumps(pr56_obj)
                if method == "GET" and path.endswith("/pulls/54"):
                    return 200, json.dumps(pr54_obj)
                if method == "GET" and "/pulls/56/files" in path:
                    return 200, json.dumps([{"filename": "src/fuzz.cpp"}])
                if method == "GET" and "/pulls/54/files" in path:
                    return 200, json.dumps([{"filename": "src/still.cpp"}])
                if method == "GET" and "/issues/56/comments" in path:
                    return 200, json.dumps(comments_by_pr[56])
                if method == "GET" and "/issues/54/comments" in path:
                    return 200, json.dumps(comments_by_pr[54])
                if method == "GET" and "/issues/comments/" in path:
                    cid = int(path.rsplit("/", 1)[-1])
                    if cid in comments_by_id:
                        return 200, json.dumps(comments_by_id[cid])
                    return 404, "{}"
                if method == "PATCH" and "/issues/comments/" in path:
                    cid = int(path.rsplit("/", 1)[-1])
                    if cid in comments_by_id and isinstance(payload, dict):
                        comments_by_id[cid]["body"] = payload["body"]
                        return 200, json.dumps(comments_by_id[cid])
                    return 404, "{}"
                if method == "POST" and "/issues/56/comments" in path:
                    next_cid[0] += 1
                    rec = {
                        "id": next_cid[0],
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/56",
                        "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                        "body": (payload or {}).get("body", ""),
                    }
                    comments_by_pr[56].append(rec)
                    comments_by_id[rec["id"]] = rec
                    return 201, json.dumps(rec)
                if method == "POST" and "/issues/54/comments" in path:
                    next_cid[0] += 1
                    rec = {
                        "id": next_cid[0],
                        "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/54",
                        "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                        "body": (payload or {}).get("body", ""),
                    }
                    comments_by_pr[54].append(rec)
                    comments_by_id[rec["id"]] = rec
                    return 201, json.dumps(rec)
                if method == "POST" and path == "/graphql":
                    nid = ((payload or {}).get("variables") or {}).get("id")
                    if nid == "PR_NODE_56":
                        pr56_obj["draft"] = False
                    elif nid == "PR_NODE_54":
                        pr54_obj["draft"] = False
                    return 200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"isDraft": False}}}})
                return 200, "[]"

            real_run_git = run_git

            def _patched_run_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    push_calls.append(list(args))
                    refspec = args[-1]
                    pushed_sha = refspec.split(":", 1)[0]
                    if c_pr_56[:12] in refspec:
                        pr56_obj["head"]["sha"] = pushed_sha
                    elif c_pr_54[:12] in refspec:
                        pr54_obj["head"]["sha"] = pushed_sha
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            def _fake_pipeline(cfg_arg, pr_arg, **kwargs):  # noqa: ANN001
                pipeline_calls.append(pr_arg.number)
                return PipelineResult(pr_number=pr_arg.number, final_markdown="Fresh clean audit.\nTriage: routine", ok=True)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            # 0. dry_run=True discovers PR #56 & logs would-drop without writing state or force-pushing
            dry_out = io.StringIO()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_pr_54, c_prereq_56)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", dry_out),
            ):
                ok_dry = run_direct_sync_cycle(cfg, max_prs=5, dry_run=True, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok_dry)
            self.assertIn("[dry-run] Auto-drop: PR #56", dry_out.getvalue())
            self.assertEqual(push_calls, [])
            self.assertEqual(pipeline_calls, [])
            self.assertEqual(load_direct_sync_state(st_path)["auto_resolved_prs"], {})

            # 1. Live Cycle 1 (same base SHA!): backfills #56 & #54, immediately drops #56, tracks #54
            rest_calls.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_pr_54, c_prereq_56)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok1 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok1)
            self.assertEqual(pipeline_calls, [56])
            self.assertEqual(len(push_calls), 1)
            self.assertIn(f"refs/heads/audit/pr-{c_pr_56[:12]}", push_calls[0][-1])
            self.assertFalse(pr56_obj["draft"])
            self.assertTrue(pr54_obj["draft"])
            self.assertIn("<details>", comments_by_id[7771]["body"])  # prior review collapsed
            self.assertIn("Auto-resolved conflict dropped:", comments_by_pr[56][-1]["body"])

            st1 = load_direct_sync_state(st_path)
            self.assertNotIn("56", st1["auto_resolved_prs"])
            self.assertIn("54", st1["auto_resolved_prs"])
            self.assertEqual(st1["auto_resolved_prs"]["54"]["last_checked_base_sha"], c_prereq_56)
            self.assertNotIn("needs_recheck", st1["auto_resolved_prs"]["54"])
            self.assertEqual(st1["auto_resolved_prs"]["54"]["conflict_files"], ["src/still.cpp"])
            self.assertEqual(st1["auto_resolved_prs"]["54"]["last_comment_id"], 7772)
            self.assertTrue(st1.get("auto_resolved_backfill_done"))

            # 2. Live Cycle 2 (master unchanged at c_prereq_56): zero REST calls for #54, zero audits
            rest_calls.clear()
            push_calls.clear()
            pipeline_calls.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_pr_54, c_prereq_56)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok2 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok2)
            self.assertEqual(rest_calls, [])
            self.assertEqual(pipeline_calls, [])
            self.assertEqual(push_calls, [])

            # 3. Live Cycle 3 (master advances to c_prereq_54): PR #54 now drops & promotes!
            pr54_obj["base"]["sha"] = c_prereq_54
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_pr_54, c_prereq_54)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok3 = run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_fake_pipeline)
            self.assertTrue(ok3)
            self.assertEqual(pipeline_calls, [54])
            self.assertFalse(pr54_obj["draft"])
            self.assertIn("<details>", comments_by_id[7772]["body"])
            self.assertEqual(load_direct_sync_state(st_path)["auto_resolved_prs"], {})

    def test_auto_resolved_backfill_safety_guards_against_human_commits_spoofing_and_loops(self) -> None:
        # 1. Banner file extractor handles both legacy & current formats and rejects traversal
        self.assertEqual(
            _extract_auto_resolved_conflict_files_from_body(
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** Clean cherry-pick onto `o/r:master` (`abcdef012345`) "
                "conflicted in `src/bitcoind.cpp`, `src/test/fuzz/fuzz.cpp`. Hunk-only AI conflict resolution."
            ),
            ["src/bitcoind.cpp", "src/test/fuzz/fuzz.cpp"],
        )
        self.assertEqual(
            _extract_auto_resolved_conflict_files_from_body(
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** 2 of 4 commits auto-resolved in "
                "`ci/test/03_test_script.sh`, `../evil.cpp` against `o/r:master` (`abcdef012345`) via scoped AI."
            ),
            ["ci/test/03_test_script.sh"],
        )
        self.assertEqual(
            _extract_auto_resolved_conflict_files_from_body(
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** 1 commit auto-resolved in conflicted files against `o/r:master`."
            ),
            [],
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            _init_repo(clone_dir, {"src/a.cpp": "v0\n"}, "base")
            c_up = _commit(clone_dir, {"src/a.cpp": "v1\n"}, "upstream pr")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None

            bot_sha = "a" * 40
            human_sha = "b" * 40
            banner_body = (
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** 1 commit auto-resolved in `src/a.cpp` "
                "against `example-org/example-repo:master` (`000000000000`).\n\n"
                f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up}\n"
            )

            def _mk_pr(
                num: int,
                *,
                head_sha: str = bot_sha,
                repo_full: str = "example-user/example-workflow",
                user: dict[str, Any] | None = None,
                head_ref: str = "",
                draft: bool = True,
            ) -> dict[str, Any]:
                return {
                    "number": num,
                    "state": "open",
                    "draft": draft,
                    "title": f"PR #{num}",
                    "user": user or {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                    "base": {"ref": "master", "sha": c_up},
                    "head": {
                        "ref": head_ref or f"mirror/pr-{c_up[:12]}",
                        "sha": head_sha,
                        "repo": {"full_name": repo_full},
                    },
                    "body": banner_body,
                }

            prs = [
                _mk_pr(101, head_sha=human_sha),  # human pushed after initial bot review
                _mk_pr(102, head_sha=human_sha),  # human pushed + manual re-review on human_sha
                _mk_pr(103, head_sha=bot_sha),    # already dropped (GraphQL promote failed)
                _mk_pr(104, head_sha=bot_sha),    # already present on master comment
                _mk_pr(105, head_sha=bot_sha, repo_full="attacker/bitcoin"),  # foreign fork spoof
                _mk_pr(106, head_sha=bot_sha),    # third-party bot comment spoof (no bot_user_id in state!)
                _mk_pr(107, head_sha=bot_sha),    # active security hold
                _mk_pr(108, head_sha=bot_sha),    # untouched bot commit + manual re-review + human chat comment -> OK!
                _mk_pr(109, head_sha=bot_sha),    # transient HTTP 502 on comments -> fail closed, NOT ignored
            ]
            comments_map: dict[int, tuple[int, str]] = {
                101: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1011,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=101 head={bot_sha[:12]} -->\nInitial",
                            }
                        ]
                    ),
                ),
                102: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1021,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": (
                                    "<!-- review-bot-superseded -->\n<details><summary>Superseded</summary>\n"
                                    f"<!-- review-bot-review pr=102 head={bot_sha[:12]} -->\nOld</details>"
                                ),
                            },
                            {
                                "id": 1022,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=102 head={human_sha[:12]} -->\nRe-reviewed human",
                            },
                        ]
                    ),
                ),
                103: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1031,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": (
                                    f"<!-- review-bot-review pr=103 head={bot_sha[:12]} -->\n"
                                    "> ✅ **Auto-resolved conflict dropped:** Replaced branch."
                                ),
                            }
                        ]
                    ),
                ),
                104: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1041,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=104 head={bot_sha[:12]} -->\nInitial",
                            },
                            {
                                "id": 1042,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": "> ℹ️ Upstream changes from `aaaaaaaaaaaa` are now already present on `master` (`bbbbbbbbbbbb`).",
                            },
                        ]
                    ),
                ),
                106: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1061,
                                "user": {"id": 999, "login": "other-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=106 head={bot_sha[:12]} -->\nSpoofed",
                            }
                        ]
                    ),
                ),
                108: (
                    200,
                    json.dumps(
                        [
                            {
                                "id": 1081,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": (
                                    "<!-- review-bot-superseded -->\n<details><summary>Superseded</summary>\n"
                                    f"<!-- review-bot-review pr=108 head={bot_sha[:12]} -->\nOld</details>"
                                ),
                            },
                            {
                                "id": 1082,
                                "user": {"id": 42, "login": "example-user", "type": "User"},
                                "body": "Wait, I wonder if these changes are now already present on master?",
                            },
                            {
                                "id": 1083,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=108 head={bot_sha[:12]} -->\nFresh manual re-review",
                            },
                        ]
                    ),
                ),
                109: (502, "Bad Gateway"),
            }
            fetched_comment_prs: list[int] = []

            def _fake_rest(method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                if method == "GET" and "/issues/" in path and "/comments" in path:
                    num = int(path.split("/issues/", 1)[1].split("/", 1)[0])
                    fetched_comment_prs.append(num)
                    return comments_map.get(num, (200, "[]"))
                return 200, "[]"

            rest_mock = mock.MagicMock(_rest_request=mock.MagicMock(side_effect=_fake_rest))
            state: dict[str, Any] = {
                "auto_resolved_prs": {},
                "auto_resolved_ignored_prs": ["999"],  # closed PR -> should be pruned
                "held_security_reviews": [
                    {
                        "hold_id": "hold-107",
                        "source_kind": "auto_drop",
                        "pr_number": 107,
                        "upstream_sha": c_up,
                        "published": False,
                    }
                ],
            }
            with mock.patch("sys.stdout", io.StringIO()):
                dirty = _backfill_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    open_target_prs=prs,
                    rest_client=rest_mock,
                    read_token="ghp_tok",
                    fork_owner="example-user",
                    state=state,
                    dry_run=False,
                    secrets=(),
                )
            self.assertTrue(dirty)
            # Only PR #108 passed all checks, with latest uncollapsed comment ID 1083
            self.assertEqual(list(state["auto_resolved_prs"].keys()), ["108"])
            self.assertEqual(state["auto_resolved_prs"]["108"]["last_comment_id"], 1083)
            self.assertTrue(state["auto_resolved_prs"]["108"]["needs_recheck"])
            # Foreign fork (#105) and held (#107) never even hit /comments
            self.assertNotIn(105, fetched_comment_prs)
            self.assertNotIn(107, fetched_comment_prs)
            # Human-modified (#101, #102) and already-handled (#103, #104) are ignored; #999 pruned; #109 NOT ignored
            self.assertEqual(state["auto_resolved_ignored_prs"], ["101", "102", "103", "104"])

            # Empty open_target_prs (API error) MUST NOT prune auto_resolved_ignored_prs
            dirty_empty = _backfill_auto_resolved_prs(
                cfg,
                cfg.direct_sync,
                open_target_prs=[],
                rest_client=rest_mock,
                read_token="ghp_tok",
                fork_owner="example-user",
                state=state,
                dry_run=False,
                secrets=(),
            )
            self.assertFalse(dirty_empty)
            self.assertEqual(state["auto_resolved_ignored_prs"], ["101", "102", "103", "104"])

    def test_auto_dropper_per_pr_deferral_compile_fail_recovery_and_transient_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(
                clone_dir,
                {"src/a.cpp": "int a() { return 0; }\n", "src/header.h": "int h();\n", "doc/notes.md": "v0\n"},
                "base",
            )
            c_a = _commit(clone_dir, {"src/a.cpp": "int a() { return 1; }\n"}, "prereq a")
            c_doc = _commit(clone_dir, {"doc/notes.md": "v1\n"}, "doc only")
            c_hdr = _commit(clone_dir, {"src/header.h": "int h(); int h2();\n"}, "add header symbol")
            # Upstream PR commits off c_a
            run_git(["checkout", "--detach", "--force", c_a], cwd=clone_dir)
            c_up_55 = _commit(clone_dir, {"src/a.cpp": "int a() { return 55; }\n"}, "pr 55")
            run_git(["checkout", "--detach", "--force", c_a], cwd=clone_dir)
            c_up_56 = _commit(clone_dir, {"src/a.cpp": "int a() { return 56; }\n"}, "pr 56")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            st_path = state_file_path(cfg.repository.work_dir)

            real_run_git = run_git

            def _skip_push(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            # Part A: Two ready entries (#56 inserted before #55) with limit=1 -> drops #55 first, defers #56, then #56 drops on same base!
            # Also GraphQL promote failure on #55 records "55" in auto_resolved_ignored_prs!
            bot_sha = "c" * 40
            state_a: dict[str, Any] = {
                "auto_resolved_prs": {
                    "56": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_56,
                        "mirror_branch": "mirror/pr-56",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 56",
                        "needs_recheck": True,
                    },
                    "55": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_55,
                        "mirror_branch": "mirror/pr-55",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 55",
                        "needs_recheck": True,
                    },
                }
            }
            dropped_order: list[int] = []

            def _rest_a(method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                if method == "GET" and path.endswith("/pulls/55"):
                    return 200, json.dumps({"number": 55, "state": "open", "draft": True, "node_id": "N55", "head": {"sha": bot_sha}})
                if method == "GET" and path.endswith("/pulls/56"):
                    return 200, json.dumps({"number": 56, "state": "open", "draft": True, "node_id": "N56", "head": {"sha": bot_sha}})
                if method == "POST" and "/comments" in path:
                    return 201, json.dumps({"id": 9001, "user": {"id": 555, "type": "Bot"}})
                if method == "POST" and path == "/graphql":
                    nid = ((payload or {}).get("variables") or {}).get("id")
                    if nid == "N55":
                        return 200, json.dumps({"errors": [{"message": "transient graphql fail"}]})
                    return 200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"isDraft": False}}}})
                return 200, "[]"

            rest_mock_a = mock.MagicMock(_rest_request=mock.MagicMock(side_effect=_rest_a))

            def _pipe_a(c, p, **kw):  # noqa: ANN001
                dropped_order.append(p.number)
                return PipelineResult(pr_number=p.number, final_markdown="Clean.\nTriage: routine", ok=True)

            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_skip_push),
                mock.patch("sys.stdout", io.StringIO()),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                dc1, pn1, _, def1 = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_a,
                    target_base_sha=c_a,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_a,
                    state=state_a,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=1,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_a,
                )
            self.assertEqual((dc1, pn1, def1), (1, 1, True))
            self.assertEqual(dropped_order, [55])
            st_mid = load_direct_sync_state(st_path)
            self.assertNotIn("55", st_mid["auto_resolved_prs"])
            self.assertIn("55", st_mid.get("auto_resolved_ignored_prs", []))  # promote failed -> ignored
            self.assertIn("56", st_mid["auto_resolved_prs"])
            self.assertTrue(st_mid["auto_resolved_prs"]["56"].get("needs_recheck"))

            # Next cycle at SAME c_a immediately drops #56!
            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_skip_push),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                dc2, pn2, _, def2 = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_a,
                    target_base_sha=c_a,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_a,
                    state=st_mid,
                    state_path=st_path,
                    daily_count=int(st_mid["daily_reviews"]["count"]),
                    processed_new=0,
                    limit=1,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_a,
                )
            self.assertEqual((dc2, pn2, def2), (2, 1, False))
            self.assertEqual(dropped_order, [55, 56])
            self.assertEqual(load_direct_sync_state(st_path)["auto_resolved_prs"], {})

            # Part B: target_compile_failed records compile_error_files & retries when src/header.h merges (not doc/notes.md!)
            state_b: dict[str, Any] = {
                "auto_resolved_prs": {
                    "60": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_55,
                        "mirror_branch": "mirror/pr-60",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 60",
                        "last_checked_base_sha": c0,
                    }
                }
            }
            rest_mock_b = mock.MagicMock(
                _rest_request=mock.MagicMock(
                    side_effect=lambda method, path, token, payload=None, retry=False, accept_statuses=frozenset(): (
                        (200, json.dumps({"number": 60, "state": "open", "draft": True, "node_id": "N60", "head": {"sha": bot_sha}}))
                        if method == "GET" and path.endswith("/pulls/60")
                        else (201, json.dumps({"id": 9100, "user": {"id": 555, "type": "Bot"}}))
                        if method == "POST" and "/comments" in path
                        else (200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"isDraft": False}}}}))
                        if method == "POST" and path == "/graphql"
                        else (200, "[]")
                    )
                )
            )
            b_pipe_calls: list[str] = []

            def _pipe_b_fail(c, p, **kw):  # noqa: ANN001
                b_pipe_calls.append("fail")
                return PipelineResult(
                    pr_number=p.number,
                    ok=False,
                    target_compile_failed=True,
                    target_compile_error="src/header.h:10:5: error: use of undeclared identifier 'h2'",
                )

            def _pipe_b_ok(c, p, **kw):  # noqa: ANN001
                b_pipe_calls.append("ok")
                return PipelineResult(pr_number=p.number, ok=True, final_markdown="Clean.\nTriage: routine")

            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_skip_push),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                # B1: src/a.cpp merged -> cherry-pick clean, compile fails citing src/header.h
                _, _, _, def_b1 = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_a,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_b,
                    state=state_b,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_b_fail,
                )
                self.assertFalse(def_b1)
                self.assertEqual(b_pipe_calls, ["fail"])
                e60 = load_direct_sync_state(st_path)["auto_resolved_prs"]["60"]
                self.assertTrue(e60["compile_failed"])
                self.assertEqual(e60["compile_error_files"], ["src/header.h"])
                self.assertEqual(e60["last_checked_base_sha"], c_a)

                # B2: doc-only master advance -> skipped (no compile retry)
                _, _, _, def_b2 = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_a,
                    target_base_sha=c_doc,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_b,
                    state=load_direct_sync_state(st_path),
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_b_ok,
                )
                self.assertFalse(def_b2)
                self.assertEqual(b_pipe_calls, ["fail"])
                self.assertEqual(load_direct_sync_state(st_path)["auto_resolved_prs"]["60"]["last_checked_base_sha"], c_doc)

                # B3: src/header.h merges (NOT src/a.cpp!) -> retries & drops PR #60!
                _, pn_b3, _, def_b3 = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_doc,
                    target_base_sha=c_hdr,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_b,
                    state=load_direct_sync_state(st_path),
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_b_ok,
                )
                self.assertEqual((pn_b3, def_b3), (1, False))
                self.assertEqual(b_pipe_calls, ["fail", "ok"])
                self.assertEqual(load_direct_sync_state(st_path)["auto_resolved_prs"], {})

            # Part C: Transient HTTP 502 on GET /pulls/61 defers without advancing last_checked_base_sha
            state_c: dict[str, Any] = {
                "auto_resolved_prs": {
                    "61": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_55,
                        "mirror_branch": "mirror/pr-61",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 61",
                        "last_checked_base_sha": c0,
                    }
                }
            }
            rest_mock_502 = mock.MagicMock(_rest_request=mock.MagicMock(return_value=(502, "Bad Gateway")))
            with mock.patch("sys.stdout", io.StringIO()):
                _, pn_c, _, def_c = _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_a,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_502,
                    state=state_c,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_b_ok,
                )
            self.assertEqual((pn_c, def_c), (0, True))
            self.assertEqual(state_c["auto_resolved_prs"]["61"]["last_checked_base_sha"], c0)

            # Part D: dry_run=True MUST NOT mutate caller's state dict in-place
            state_d_before = {
                "auto_resolved_prs": {
                    "61": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_55,
                        "mirror_branch": "mirror/pr-61",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 61",
                        "needs_recheck": True,
                    }
                }
            }
            state_d_snapshot = json.loads(json.dumps(state_d_before))
            rest_mock_d = mock.MagicMock(
                _rest_request=mock.MagicMock(
                    return_value=(
                        200,
                        json.dumps({"number": 61, "state": "open", "draft": True, "head": {"sha": "d" * 40}}),
                    )
                )
            )
            with mock.patch("sys.stdout", io.StringIO()):
                _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c_a,
                    target_base_sha=c_a,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_d,
                    state=state_d_before,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=True,
                    secrets=(),
                    pipeline_runner=_pipe_b_ok,
                )
            self.assertEqual(state_d_before, state_d_snapshot)

            # Part E: Repeated compile failure without extractable diagnostic files clears stale compile_error_files
            state_e: dict[str, Any] = {
                "auto_resolved_prs": {
                    "60": {
                        "upstream_base_sha": c_a,
                        "upstream_head_sha": c_up_55,
                        "mirror_branch": "mirror/pr-60",
                        "bot_pushed_sha": bot_sha,
                        "conflict_files": ["src/a.cpp"],
                        "pr_title": "PR 60",
                        "compile_failed": True,
                        "compile_error_files": ["src/old_stale.h"],
                        "last_checked_base_sha": c0,
                    }
                }
            }

            def _pipe_e_linker_fail(c, p, **kw):  # noqa: ANN001
                return PipelineResult(
                    pr_number=p.number,
                    ok=False,
                    target_compile_failed=True,
                    target_compile_error="ld: undefined reference to symbol_x",
                )

            with mock.patch("sys.stdout", io.StringIO()):
                _reconcile_auto_resolved_prs(
                    cfg,
                    cfg.direct_sync,
                    prev_target_base_sha=c0,
                    target_base_sha=c_hdr,
                    fork_token="ghp_tok",
                    read_token="ghp_tok",
                    get_app_token=lambda: "ghs_tok",
                    rest_client=rest_mock_b,
                    state=state_e,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    limit=5,
                    dry_run=False,
                    secrets=(),
                    pipeline_runner=_pipe_e_linker_fail,
                )
            e60_cleared = load_direct_sync_state(st_path)["auto_resolved_prs"]["60"]
            self.assertTrue(e60_cleared["compile_failed"])
            self.assertNotIn("compile_error_files", e60_cleared)

    def test_auto_resolved_backfill_retries_after_transient_errors_paginates_and_guards_unpinned_bots(self) -> None:
        from dataclasses import replace as dc_replace

        # 1. _load_open_target_prs paginates even in dry_run=True when recent PRs >= 100, and reports completeness
        recent_100 = [{"number": 200 - i, "state": "closed"} for i in range(100)]
        page1_open = [{"number": 200 - i, "state": "open"} for i in range(100)]
        page2_open = [{"number": 56, "state": "open", "draft": True}, {"number": 54, "state": "open", "draft": True}]
        seen_open_paths: list[str] = []

        def _fake_open_pages(method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
            seen_open_paths.append(path)
            if "&page=2" in path:
                return 200, json.dumps(page2_open)
            return 200, json.dumps(page1_open)

        rc_pages = mock.MagicMock(_rest_request=mock.MagicMock(side_effect=_fake_open_pages))
        complete_dry: list[bool] = []
        loaded_dry = _load_open_target_prs(
            rc_pages,
            "tok",
            "org/repo",
            fallback_recent_prs=recent_100,
            dry_run=True,
            out_complete=complete_dry,
        )
        self.assertEqual(complete_dry, [True])
        self.assertEqual(len(loaded_dry), 102)
        self.assertIn(56, {p["number"] for p in loaded_dry})
        self.assertEqual(len(seen_open_paths), 2)

        # Page 2 HTTP 502 -> reports complete=False and merges fallback without losing page 1
        def _fake_open_page2_fail(method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
            if "&page=2" in path:
                return 502, "Bad Gateway"
            return 200, json.dumps(page1_open)

        rc_page2_fail = mock.MagicMock(_rest_request=mock.MagicMock(side_effect=_fake_open_page2_fail))
        complete_fail: list[bool] = []
        _load_open_target_prs(
            rc_page2_fail,
            "tok",
            "org/repo",
            fallback_recent_prs=recent_100,
            dry_run=False,
            out_complete=complete_fail,
        )
        self.assertEqual(complete_fail, [False])

        # 2. _verify_auto_resolved_draft_pr_comments:
        #    (a) rejects unpinned third-party bot spoofing when PR author is fork_owner (no bot_user_id/bot_login)
        #    (b) accepts shortened 8-hex marker prefix matching live_head_sha
        #    (c) fails closed ("no_marker") when comment pagination is truncated at 5 full pages (500 comments)
        live_sha = "abcdef1234567890" + ("0" * 24)
        rc_unpinned_spoof = mock.MagicMock(
            _rest_request=mock.MagicMock(
                return_value=(
                    200,
                    json.dumps(
                        [
                            {
                                "id": 5001,
                                "user": {"id": 999, "login": "evil-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=70 head={live_sha[:12]} -->\nSpoof",
                            }
                        ]
                    ),
                )
            )
        )
        self.assertEqual(
            _verify_auto_resolved_draft_pr_comments(
                rc_unpinned_spoof,
                "tok",
                "org/repo",
                70,
                live_sha,
                expected_bot_user_id=None,
                expected_bot_login="",
                fork_owner="example-user",
            ),
            ("no_marker", None),
        )

        rc_short_marker = mock.MagicMock(
            _rest_request=mock.MagicMock(
                return_value=(
                    200,
                    json.dumps(
                        [
                            {
                                "id": 5002,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=71 head={live_sha[:8]} -->\nShort head marker",
                            }
                        ]
                    ),
                )
            )
        )
        self.assertEqual(
            _verify_auto_resolved_draft_pr_comments(
                rc_short_marker,
                "tok",
                "org/repo",
                71,
                live_sha,
                expected_bot_user_id=555,
                expected_bot_login="review-bot[bot]",
                fork_owner="example-user",
            ),
            ("verified", 5002),
        )

        full_page_comments = [
            {
                "id": 6000 + i,
                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                "body": f"<!-- review-bot-review pr=72 head={live_sha[:12]} -->\nChat" if i == 0 else "noise",
            }
            for i in range(100)
        ]
        rc_truncated = mock.MagicMock(_rest_request=mock.MagicMock(return_value=(200, json.dumps(full_page_comments))))
        self.assertEqual(
            _verify_auto_resolved_draft_pr_comments(
                rc_truncated,
                "tok",
                "org/repo",
                72,
                live_sha,
                expected_bot_user_id=555,
                expected_bot_login="review-bot[bot]",
                fork_owner="example-user",
            ),
            ("no_marker", None),
        )

        # 3. _has_auto_resolved_prs_to_check skips entries under an active security hold (no idle spin loop)
        held_state = {
            "held_security_reviews": [
                {"hold_id": "h-85", "source_kind": "auto_drop", "pr_number": 85, "upstream_sha": "a" * 40, "published": False}
            ]
        }
        held_auto_map = {
            "85": {
                "upstream_base_sha": "1" * 40,
                "upstream_head_sha": "a" * 40,
                "mirror_branch": "mirror/pr-85",
                "bot_pushed_sha": "2" * 40,
                "conflict_files": ["src/a.cpp"],
                "needs_recheck": True,
            }
        }
        self.assertFalse(
            _has_auto_resolved_prs_to_check(
                held_auto_map,
                prev_target_base_sha="3" * 40,
                target_base_sha="3" * 40,
                state=held_state,
            )
        )

        # 4. End-to-end backfill retry after transient /pulls 502 and /comments 502 + pr_reviews update on drop
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/fuzz.cpp": "int f() {\n    return 0;\n}\n"}, "base")
            c_prereq = _commit(clone_dir, {"src/fuzz.cpp": "int f() {\n    return 1;\n}\n"}, "prereq")
            c_up = _commit(clone_dir, {"src/fuzz.cpp": "int f() {\n    return 2;\n}\n"}, "upstream pr")
            run_git(["update-ref", "refs/remotes/upstream/master", c_up], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            bot_sha = "e" * 40
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c_up,
                    "last_target_base_sha": c_prereq,
                    "auto_resolved_prs": {},
                    "pr_reviews": {"56": {"count": 1, "last_head_sha": bot_sha, "last_comment_id": 7700}},
                    "bot_user_id": 555,
                    "bot_login": "review-bot[bot]",
                },
            )

            pr56 = {
                "number": 56,
                "state": "open",
                "draft": True,
                "node_id": "N56",
                "title": "[Review] Merge upstream PR 35911",
                "html_url": "https://github.com/example-org/example-repo/pull/56",
                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                "base": {"ref": "master", "sha": c_prereq},
                "head": {
                    "ref": f"audit/pr-{c_up[:12]}",
                    "sha": bot_sha,
                    "repo": {"full_name": "example-user/example-workflow"},
                },
                "body": (
                    f"> ⚠️ **Draft PR (auto-resolved merge conflict):** Clean cherry-pick onto "
                    f"`example-org/example-repo:master` (`{c0[:12]}`) conflicted in `src/fuzz.cpp`.\n\n"
                    f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up}\n"
                ),
            }
            phase = ["pulls_502"]
            pushed_shas: list[str] = []

            def _rest_retry(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                if method == "GET" and "/pulls?" in path:
                    if phase[0] == "pulls_502":
                        return 502, "Bad Gateway"
                    return 200, json.dumps([pr56])
                if method == "GET" and "/issues/56/comments" in path:
                    if phase[0] == "comments_502":
                        return 502, "Bad Gateway"
                    return 200, json.dumps(
                        [
                            {
                                "id": 7700,
                                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
                                "body": f"<!-- review-bot-review pr=56 head={bot_sha[:12]} -->\nInit",
                            }
                        ]
                    )
                if method == "GET" and path.endswith("/pulls/56"):
                    return 200, json.dumps(pr56)
                if method == "POST" and "/issues/56/comments" in path:
                    return 201, json.dumps({"id": 8800, "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"}})
                if method == "POST" and path == "/graphql":
                    pr56["draft"] = False
                    return 200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"isDraft": False}}}})
                return 200, "[]"

            real_run_git = run_git

            def _git_capture(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    pushed_shas.append(args[-1].split(":", 1)[0])
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            env = {"GH_TOKEN": "ghp_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            # Cycle 1: /pulls returns 502 -> auto_resolved_backfill_done MUST stay False!
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _rest_retry),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=lambda c, p, **kw: PipelineResult(pr_number=p.number, ok=True, final_markdown="ok\nTriage: routine"))
            self.assertFalse(load_direct_sync_state(st_path).get("auto_resolved_backfill_done", False))

            # Cycle 2: /pulls succeeds, /comments returns 502 -> auto_resolved_backfill_done STILL False!
            phase[0] = "comments_502"
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _rest_retry),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=lambda c, p, **kw: PipelineResult(pr_number=p.number, ok=True, final_markdown="ok\nTriage: routine"))
            st_c2 = load_direct_sync_state(st_path)
            self.assertFalse(st_c2.get("auto_resolved_backfill_done", False))
            self.assertNotIn("56", st_c2.get("auto_resolved_ignored_prs", []))

            # Cycle 3 (same base SHA!): GitHub recovers -> backfills & drops PR #56, updates pr_reviews, sets backfill_done=True!
            phase[0] = "ok"
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _rest_retry),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_git_capture),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=lambda c, p, **kw: PipelineResult(pr_number=p.number, ok=True, final_markdown="Fresh.\nTriage: routine"))
            st_c3 = load_direct_sync_state(st_path)
            self.assertTrue(st_c3.get("auto_resolved_backfill_done"))
            self.assertEqual(st_c3["auto_resolved_prs"], {})
            self.assertEqual(len(pushed_shas), 1)
            self.assertFalse(pr56["draft"])
            self.assertEqual(st_c3["pr_reviews"]["56"]["last_head_sha"], pushed_shas[0])
            self.assertEqual(st_c3["pr_reviews"]["56"]["last_reviewed_head_sha"], pushed_shas[0])
            self.assertEqual(st_c3["pr_reviews"]["56"]["last_reviewed_base_sha"], c_prereq)
            self.assertEqual(st_c3["pr_reviews"]["56"]["last_comment_id"], 8800)

    def test_auto_drop_strips_stale_draft_banner_for_audit_and_patches_pr_body(self) -> None:
        from bitcoin_review_bot.direct_sync import _strip_auto_resolved_draft_banner

        # 1. Legacy 1-line banner with 6-space indented ``` inside range-diff (PR #54 shape)
        legacy_body = (
            "> ⚠️ **Draft PR (auto-resolved merge conflict):** Clean cherry-pick onto `org/repo:master` "
            "(`ed7c821f93d5`) conflicted in `contrib/seeds/README.md`.\n"
            "\n"
            "<details>\n"
            "<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>\n"
            "\n"
            "```diff\n"
            "      ## contrib/seeds/README.md ##\n"
            "      ```\n"
            "    - old\n"
            "    + new\n"
            "```\n"
            "</details>\n"
            "\n"
            "Upstream commit: https://github.com/bitcoin/bitcoin/commit/eae1f9b168cb67fbf7c023e42efa944813ece25a\n"
            "\n"
            "Pull request description:\n  Adds fish.foo.\n"
        )
        stripped_legacy = _strip_auto_resolved_draft_banner(legacy_body)
        self.assertTrue(stripped_legacy.startswith("Upstream commit: https://github.com/bitcoin/bitcoin/commit/eae1f9b168cb"))
        self.assertNotIn("Draft PR (auto-resolved merge conflict)", stripped_legacy)
        self.assertNotIn("Conflict Resolution Delta", stripped_legacy)
        self.assertIn("Adds fish.foo.", stripped_legacy)

        # 2. Current 2-line banner shape (PR #117)
        current_body = (
            "> ⚠️ **Draft PR (auto-resolved merge conflict):** 1 commit auto-resolved in `a.cpp`.\n"
            "> If prerequisite PRs merge into `master` first, this branch will automatically drop.\n"
            "\n"
            "<details>\n"
            "<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>\n"
            "\n"
            "````diff\n"
            "+</details>\n"
            "````\n"
            "</details>\n"
            "\n"
            "Upstream commit: https://github.com/bitcoin/bitcoin/commit/" + "a" * 40 + "\n"
        )
        stripped_current = _strip_auto_resolved_draft_banner(current_body)
        self.assertEqual(
            stripped_current,
            "Upstream commit: https://github.com/bitcoin/bitcoin/commit/" + "a" * 40 + "\n",
        )

        # 3. Fail-safe on unclosed <details> or empty remainder or non-draft body
        unclosed = (
            "> ⚠️ **Draft PR (auto-resolved merge conflict):** conflicted in `a.cpp`.\n\n"
            "<details>\n<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>\nno close\n"
        )
        self.assertEqual(_strip_auto_resolved_draft_banner(unclosed), unclosed)
        banner_only = "> ⚠️ **Draft PR (auto-resolved merge conflict):** conflicted in `a.cpp`.\n"
        self.assertEqual(_strip_auto_resolved_draft_banner(banner_only), banner_only)
        normal_body = "Upstream commit: https://github.com/bitcoin/bitcoin/commit/" + "b" * 40 + "\n"
        self.assertEqual(_strip_auto_resolved_draft_banner(normal_body), normal_body)

        # 4. End-to-end auto-drop strips synthetic_pr.body passed to auditors AND PATCHes GitHub PR body
        from dataclasses import replace as dc_replace

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clone_dir = root / "clone"
            c_base = _init_repo(clone_dir, {"a.txt": "base\n"}, "base")
            c_prereq = _commit(clone_dir, {"a.txt": "prereq\n"}, "prereq")
            c_up = _commit(clone_dir, {"a.txt": "prereq\nfeature\n"}, "upstream feature")
            run_git(["update-ref", "refs/remotes/upstream/master", c_up], cwd=clone_dir)

            run_git(["checkout", "--detach", c_base], cwd=clone_dir)
            (clone_dir / "a.txt").write_text("base\nfeature\n", encoding="utf-8")
            run_git(["add", "a.txt"], cwd=clone_dir)
            run_git(["commit", "-m", "auto-resolved draft"], cwd=clone_dir)
            bot_sha = run_git(["rev-parse", "HEAD"], cwd=clone_dir).stdout.strip()

            pem_path = root / "app.pem"
            pem_path.write_text("fake", encoding="utf-8")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem_path,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                repository=dc_replace(base_cfg.repository, reviewed_label="", help_wanted_label=""),
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    auto_resolve_conflicts=True,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            save_direct_sync_state(
                st_path,
                {
                    "last_seen_sha": c_up,
                    "last_target_base_sha": c_prereq,
                    "bot_user_id": 555,
                    "bot_login": "review-bot[bot]",
                    "auto_resolved_prs": {
                        "56": {
                            "upstream_base_sha": c_prereq,
                            "upstream_head_sha": c_up,
                            "mirror_branch": f"audit/pr-{c_up[:12]}",
                            "bot_pushed_sha": bot_sha,
                            "conflict_files": ["a.txt"],
                            "pr_title": "[Review] Merge upstream feature",
                            "needs_recheck": True,
                        }
                    },
                    "auto_resolved_backfill_done": True,
                },
            )

            stale_pr_body = (
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** Clean cherry-pick onto `org/repo:master` "
                "(`000000000000`) conflicted in `a.txt`.\n\n"
                "<details>\n"
                "<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>\n\n"
                "```diff\n1: abc ! 1: def stale range-diff\n```\n"
                "</details>\n\n"
                f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up}\n\n"
                "Real upstream summary.\n"
            )
            pr56: dict[str, Any] = {
                "number": 56,
                "state": "open",
                "draft": True,
                "node_id": "PR_kwDO56",
                "title": "[Review] Merge upstream feature",
                "body": stale_pr_body,
                "html_url": "https://github.com/example-org/example-repo/pull/56",
                "base": {"ref": "master", "sha": c_base},
                "head": {
                    "ref": f"audit/pr-{c_up[:12]}",
                    "sha": bot_sha,
                    "repo": {"full_name": "fork-owner/example-fork"},
                },
                "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"},
            }
            audited_bodies: list[str] = []
            patched_pr_bodies: list[str] = []

            def _rest_patch(
                self_client: Any,
                method: str,
                path: str,
                token: str,
                payload: Any = None,
                *,
                retry: bool = False,
                accept_statuses: Any = (),
            ) -> tuple[int, str]:
                if method == "GET" and "/pulls?" in path:
                    return 200, json.dumps([pr56])
                if method == "GET" and path.endswith("/pulls/56"):
                    return 200, json.dumps(pr56)
                if method == "PATCH" and path.endswith("/pulls/56"):
                    if isinstance(payload, dict) and isinstance(payload.get("body"), str):
                        patched_pr_bodies.append(payload["body"])
                        pr56["body"] = payload["body"]
                    return 200, json.dumps(pr56)
                if method == "POST" and "/issues/56/comments" in path:
                    return 201, json.dumps({"id": 9101, "user": {"id": 555, "login": "review-bot[bot]", "type": "Bot"}})
                if method == "POST" and path == "/graphql":
                    pr56["draft"] = False
                    return 200, json.dumps({"data": {"markPullRequestReadyForReview": {"pullRequest": {"isDraft": False}}}})
                return 200, "[]"

            real_run_git = run_git

            def _git_noop_push(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            def _capture_runner(c: Any, pr_info: Any, **kw: Any) -> PipelineResult:
                audited_bodies.append(pr_info.body)
                return PipelineResult(pr_number=pr_info.number, ok=True, final_markdown="Clean audit.\nTriage: routine")

            env = {"GH_TOKEN": "ghp_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_prereq)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _rest_patch),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_git_noop_push),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                run_direct_sync_cycle(cfg, max_prs=5, pipeline_runner=_capture_runner)

            expected_clean = f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up}\n\nReal upstream summary.\n"
            self.assertEqual(audited_bodies, [expected_clean])
            self.assertEqual(patched_pr_bodies, [expected_clean])
            self.assertFalse(pr56["draft"])

    def test_handle_security_hold_preserves_semicolon_reasons_without_shattering(self) -> None:
        from bitcoin_review_bot.direct_sync import _handle_security_hold
        from bitcoin_review_bot.models import ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import load_private_repro_bundle

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            combined_reason = "Crash in src/net.cpp: SIGSEGV; Remote P2P DoS; affects mainnet"
            held_res = PipelineResult(
                pr_number=121,
                final_markdown="## Summary\nHold body\nTriage: help-wanted\n",
                help_wanted=True,
                ok=True,
                repro_result=ReproVerificationSummary(
                    ran=True,
                    verified_count=1,
                    security_hold=True,
                    security_hold_reasons=(combined_reason,),
                ),
                security_hold=True,
                security_hold_reason=combined_reason,
                security_hold_reasons=(combined_reason,),
            )
            state: dict[str, Any] = {"held_security_reviews": []}
            state_path = root / "work" / "direct_sync_state.json"
            with (
                mock.patch("bitcoin_review_bot.direct_sync.DiscordWebhookNotifier.notify_security_hold", return_value=True),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                _daily, _proc, hold_id, md_path = _handle_security_hold(
                    cfg,
                    source_kind="p2_target_pr",
                    pr_number=121,
                    base_sha=c0,
                    head_sha=c0,
                    title="PR #121",
                    url="https://github.com/example-org/example-repo/pull/121",
                    ref_label="example-org/example-repo#121",
                    result=held_res,
                    publish_metadata={"pr_number": 121},
                    state=state,
                    state_path=state_path,
                    daily_count=0,
                    processed_new=0,
                    notifier=None,
                    secrets=(),
                )
            bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
            self.assertEqual(bundle["security_hold_reasons"], [combined_reason])
            md_text = md_path.read_text(encoding="utf-8")
            sec_section = md_text.split("## Security Hold Reasons\n", 1)[1].split("\n\n## ", 1)[0]
            self.assertEqual(sec_section.splitlines(), [f"- {combined_reason}"])

    def test_max_rigor_quota_classification_embed_tokens_and_dry_run_checklists_preflight(self) -> None:
        from dataclasses import replace as dc_replace

        from bitcoin_review_bot.direct_sync import (
            _extract_post_review_embed_meta,
            _is_quota_blocked_result,
            _preflight_quota_failure_details,
        )
        from bitcoin_review_bot.models import PreflightResult, StageResult, TokenUsage

        # 1. checklists_dir and audit_worker preflight failures MUST NOT be classified as LLM quota blocks
        cl_fail_new = PipelineResult(
            pr_number=1,
            ok=False,
            degraded=True,
            preflight_failed=True,
            quota_blocked=False,
            error="Pre-audit preflight check failed: checklists_dir: zero recognized files",
        )
        cl_fail_legacy = PipelineResult(
            pr_number=1,
            ok=False,
            degraded=True,
            preflight_failed=True,
            quota_blocked=False,
            error="Pre-audit credit/quota check failed: checklists_dir: zero recognized files",
        )
        worker_fail_legacy = PipelineResult(
            pr_number=1,
            ok=False,
            degraded=True,
            preflight_failed=True,
            quota_blocked=False,
            error="Pre-audit credit/quota check failed: audit_worker: warming",
        )
        llm_fail_flag = PipelineResult(
            pr_number=1,
            ok=False,
            degraded=True,
            preflight_failed=True,
            quota_blocked=True,
            error="Pre-audit credit/quota check failed: agy_cli_xhigh: low quota",
        )
        llm_fail_mixed = PipelineResult(
            pr_number=1,
            ok=False,
            degraded=True,
            preflight_failed=True,
            quota_blocked=False,
            error="Pre-audit credit/quota check failed: checklists_dir: bad; agy_cli_xhigh: low quota",
        )
        self.assertFalse(_is_quota_blocked_result(cl_fail_new))
        self.assertFalse(_is_quota_blocked_result(cl_fail_legacy))
        self.assertFalse(_is_quota_blocked_result(worker_fail_legacy))
        self.assertTrue(_is_quota_blocked_result(llm_fail_flag))
        self.assertTrue(_is_quota_blocked_result(llm_fail_mixed))

        pf_non_llm = [
            PreflightResult(backend_name="agy_cli_xhigh", ok=True, summary="ok"),
            PreflightResult(backend_name="audit_worker", ok=False, reason="warming"),
            PreflightResult(backend_name="checklists_dir", ok=False, reason="zero recognized files"),
        ]
        self.assertEqual(_preflight_quota_failure_details(pf_non_llm), "")
        pf_with_llm = [
            *pf_non_llm,
            PreflightResult(backend_name="agy_cli_xhigh", ok=False, reason="5h quota below floor"),
        ]
        self.assertEqual(
            _preflight_quota_failure_details(pf_with_llm),
            "agy_cli_xhigh: 5h quota below floor",
        )

        # 2. _extract_post_review_embed_meta sums checklist_auditor, challenger, and challenge_reconcile tokens
        def _mk_stage(name: str, total: int, calls: int) -> StageResult:
            return StageResult(
                stage_name=name,
                backend_name="agy_cli_xhigh",
                model="gemini-4-neon-xhigh",
                body="ok",
                usage=TokenUsage(prompt=total, total=total, api_calls=calls),
                elapsed_s=1.0,
                rounds_used=1,
                help_wanted=False,
                ok=True,
            )

        pr_res = PipelineResult(
            pr_number=42,
            audit_a=_mk_stage("Audit A", 1000, 2),
            audit_b=_mk_stage("Audit B", 1100, 2),
            checklist_auditor=_mk_stage("Checklist Auditor", 1200, 3),
            test_auditor=_mk_stage("Test Auditor", 900, 1),
            judge=_mk_stage("Judge", 1500, 2),
            challenger=_mk_stage("Challenger", 1300, 2),
            challenge_reconcile=_mk_stage("Judge (Challenge Reconcile)", 800, 1),
            ok=True,
        )
        triage, _dyn, tokens_summary, _health = _extract_post_review_embed_meta(
            "## Summary\n\nTriage: help-wanted\n",
            pr_res,
        )
        self.assertEqual(triage, "help-wanted")
        self.assertEqual(tokens_summary, "7,800 tok (13 calls)")

        # 3. dry_run=True triggers preflight when checklists_dir is configured (even with check_credits=False)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            cl_dir = root / "checklists"
            cl_dir.mkdir()
            (cl_dir / "general.md").write_text("# Valid\n- Check.\n", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int f() { return 1; }\n"}, "feat: change")
            run_git(["update-ref", "refs/remotes/upstream/master", c1], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            cfg = dc_replace(cfg, pipeline=dc_replace(cfg.pipeline, checklists_dir=cl_dir))
            # Now remove recognized file so dry-run preflight reports checklists_dir=FAIL
            (cl_dir / "general.md").unlink()
            (cl_dir / "README.example.md").write_text("# Example\n", encoding="utf-8")

            stdout_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_test_tok"}, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c1, c0)),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_t", "")),
                mock.patch("bitcoin_review_bot.direct_sync.revoke_installation_token"),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("sys.stdout", stdout_buf),
            ):
                ok_dry = run_direct_sync_cycle(cfg, dry_run=True)
            self.assertTrue(ok_dry)
            dry_out = stdout_buf.getvalue()
            self.assertIn("[dry-run] AI credits/quotas (PAUSED):", dry_out)
            self.assertIn("checklists_dir=FAIL", dry_out)

    def test_rebase_direct_sync_pr_and_cli_subcommand(self) -> None:
        from bitcoin_review_bot.cli import main as cli_main
        from bitcoin_review_bot.direct_sync import (
            load_manual_rereview_queue,
            rebase_direct_sync_pr,
        )
        from bitcoin_review_bot.lock import FileLock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int a = 0;\n", "src/b.cpp": "int b = 0;\n"}, "base")
            c_up = _commit(clone_dir, {"src/a.cpp": "int a = 1;\n"}, "upstream fix a")
            run_git(["checkout", "-b", "target_branch", c0], cwd=clone_dir)
            c_target = _commit(clone_dir, {"src/b.cpp": "int b = 2;\n"}, "target diverged b")
            c_target_conflict = _commit(clone_dir, {"src/a.cpp": "int a = 99;\n"}, "target conflict a")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None

            old_sha = "1" * 40
            stale_banner_body = (
                "> ⚠️ **Draft PR (auto-resolved merge conflict):** 1 commit auto-resolved in `src/a.cpp` "
                "against `example-org/example-repo:master` (`000000000000`).\n"
                "> If prerequisite PRs merge into `master` first, this branch will drop.\n\n"
                "<details>\n<summary>Conflict Resolution Delta (git range-diff vs upstream)</summary>\n\n"
                "```diff\n-old\n+new\n```\n</details>\n\n"
                f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{c_up}\n\n"
                "Original body text."
            )
            pr_store: dict[int, dict[str, Any]] = {
                103: {
                    "number": 103,
                    "state": "open",
                    "draft": False,
                    "base": {"ref": "master", "sha": c0},
                    "head": {
                        "ref": f"mirror/pr-{c_up[:12]}",
                        "sha": old_sha,
                        "repo": {"full_name": "example-user/example-workflow"},
                    },
                    "body": stale_banner_body,
                },
                93: {
                    "number": 93,
                    "state": "open",
                    "draft": False,
                    "base": {"ref": "master", "sha": c0},
                    "head": {
                        "ref": f"mirror/pr-{c_up[:12]}",
                        "sha": old_sha,
                        "repo": {"full_name": "example-user/example-workflow"},
                    },
                    "body": stale_banner_body,
                },
                100: {
                    "number": 100,
                    "state": "open",
                    "draft": True,
                    "base": {"ref": "master", "sha": c0},
                    "head": {
                        "ref": f"mirror/pr-{c_up[:12]}",
                        "sha": old_sha,
                        "repo": {"full_name": "example-user/example-workflow"},
                    },
                    "body": stale_banner_body,
                },
                200: {
                    "number": 200,
                    "state": "open",
                    "draft": False,
                    "base": {"ref": "master", "sha": c0},
                    "head": {
                        "ref": "human-feature",
                        "sha": old_sha,
                        "repo": {"full_name": "jonatack/bitcoin"},
                    },
                    "body": "Human PR",
                },
            }
            patched_bodies: dict[int, str] = {}
            revoked_tokens: list[str] = []
            push_calls: list[list[str]] = []

            def _fake_rest(self_client, method, path, token, payload=None, retry=False, accept_statuses=frozenset()):  # noqa: ANN001
                for num, obj in pr_store.items():
                    if method == "GET" and path.endswith(f"/pulls/{num}"):
                        return 200, json.dumps(obj)
                    if method == "PATCH" and path.endswith(f"/pulls/{num}"):
                        new_b = str((payload or {}).get("body") or "")
                        patched_bodies[num] = new_b
                        obj["body"] = new_b
                        return 200, json.dumps(obj)
                return 404, "{}"

            real_run_git = run_git

            def _patched_run_git(args, *, cwd, timeout_s=120.0, env=None, check=True):  # noqa: ANN001
                if args and args[0] == "push":
                    push_calls.append(list(args))
                    return subprocess.CompletedProcess(["git", *args], 0, "", "")
                return real_run_git(args, cwd=cwd, timeout_s=timeout_s, env=env, check=check)

            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}

            # 1. --strip-banner-only on PR #93 cleans body without pushing and is idempotent
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_strip", "")),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.revoke_installation_token",
                    side_effect=lambda t: revoked_tokens.append(t),
                ),
            ):
                res93 = rebase_direct_sync_pr(cfg, 93, strip_banner_only=True)
                self.assertTrue(res93["ok"])
                self.assertTrue(res93["body_updated"])
                self.assertFalse(res93["pushed"])
                self.assertNotIn("Draft PR (auto-resolved merge conflict)", patched_bodies[93])
                self.assertTrue(patched_bodies[93].startswith("Upstream commit:"))
                self.assertEqual(revoked_tokens, ["ghs_strip"])
                # Second run is a clean no-op
                res93_noop = rebase_direct_sync_pr(cfg, 93, strip_banner_only=True)
                self.assertTrue(res93_noop["ok"])
                self.assertFalse(res93_noop["body_updated"])

            # 2. Full rebase on PR #103 force-pushes with lease, strips banner, and queues pinned re-review
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_target)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.mint_installation_token", return_value=("ghs_103", "")),
                mock.patch(
                    "bitcoin_review_bot.direct_sync.revoke_installation_token",
                    side_effect=lambda t: revoked_tokens.append(t),
                ),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
            ):
                res103 = rebase_direct_sync_pr(cfg, 103, queue_rereview=True, allow_dynamic=False)
                self.assertTrue(res103["ok"])
                self.assertTrue(res103["pushed"])
                self.assertTrue(res103["body_updated"])
                self.assertTrue(res103["rereview_queued"])
                self.assertEqual(len(push_calls), 1)
                self.assertIn(f"--force-with-lease=refs/heads/mirror/pr-{c_up[:12]}:{old_sha}", push_calls[0])
                self.assertNotIn("Draft PR (auto-resolved merge conflict)", patched_bodies[103])
                self.assertIn("ghs_103", revoked_tokens)

                q = load_manual_rereview_queue(cfg.repository.work_dir)
                self.assertEqual(len(q), 1)
                self.assertEqual(q[0]["pr_number"], 103)
                self.assertEqual(q[0]["head_sha"], res103["new_head_sha"])
                self.assertFalse(q[0]["allow_dynamic"])

            # 3. Conflict against live target returns ok=False without pushing
            push_calls.clear()
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c_up, c_target_conflict)),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
                mock.patch("bitcoin_review_bot.direct_sync.run_git", side_effect=_patched_run_git),
            ):
                res_conf = rebase_direct_sync_pr(cfg, 103)
                self.assertFalse(res_conf["ok"])
                self.assertEqual(res_conf["mode"], "conflict")
                self.assertEqual(res_conf["conflict_files"], ["src/a.cpp"])
                self.assertEqual(push_calls, [])

            # 4. Safety rejections: Draft PR without --allow-draft, non-bot PR, and busy review.lock in CLI
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", _fake_rest),
            ):
                with self.assertRaisesRegex(RuntimeError, "active Draft PR"):
                    rebase_direct_sync_pr(cfg, 100)
                with self.assertRaisesRegex(RuntimeError, "Draft PR"):
                    rebase_direct_sync_pr(cfg, 100, strip_banner_only=True)
                with self.assertRaisesRegex(RuntimeError, "non-bot PR"):
                    rebase_direct_sync_pr(cfg, 200)

                lock = FileLock(cfg.repository.work_dir / "review.lock", blocking=False)
                lock.acquire()
                try:
                    err_buf = io.StringIO()
                    with mock.patch("sys.stderr", err_buf):
                        rc_locked = cli_main(["--config", str(cfg_path), "rebase-pr", "103"])
                    self.assertEqual(rc_locked, 2)
                    self.assertIn("review.lock", err_buf.getvalue())

                    # --strip-banner-only works even while review.lock is held (no clone access)
                    out_buf = io.StringIO()
                    with mock.patch("sys.stdout", out_buf):
                        rc_strip = cli_main(
                            ["--config", str(cfg_path), "rebase-pr", "93", "--strip-banner-only"]
                        )
                    self.assertEqual(rc_strip, 0)
                    self.assertIn("no stale Draft banner", out_buf.getvalue())
                finally:
                    lock.release()

    def test_publish_held_reconstructs_dynamic_summary_for_post_review_qa_and_embed(self) -> None:
        from dataclasses import replace as dc_replace

        from bitcoin_review_bot.direct_sync import (
            _execute_publish_held_queue,
            _handle_security_hold,
        )
        from bitcoin_review_bot.models import DynamicVerificationResult, ReproVerificationSummary
        from bitcoin_review_bot.post_review import run_post_review_audit as real_run_post_review_audit
        from bitcoin_review_bot.repro_verify import (
            generate_hold_id,
            load_private_repro_bundle,
            persist_private_repro_bundle,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int f() { return 1; }\n"}, "Head")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None

            post_review_webhook = "https://discord.com/api/webhooks/888/publish-held-qa-secret"
            cfg = dc_replace(
                base_cfg,
                pipeline=dc_replace(base_cfg.pipeline, post_review_auditor="agy_cli"),
                webhook=WebhookConfig(
                    url="",
                    url_env="UNSET_PRIMARY_WEBHOOK",
                    post_review_url=post_review_webhook,
                ),
            )
            assert cfg.direct_sync is not None
            st_path = cfg.repository.work_dir / "direct_sync_state.json"
            state: dict[str, Any] = {}
            embed_posts: list[tuple[str, dict[str, Any]]] = []

            def _fake_http_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
                embed_posts.append((url, json.loads(body.decode("utf-8"))))
                return 204

            notifier = DiscordWebhookNotifier(
                "",
                http_post_fn=_fake_http_post,
                sleep_fn=lambda _: None,
            )

            held_dyn = DynamicVerificationResult(
                ok=True,
                ran=True,
                all_passed=True,
                timed_out=False,
                elapsed_s=91.2,
                summary_line="build OK; ctest 15/15; mutation 2 survivors",
                survivors_count=2,
                mutation_stage2_untested=1,
                mutation_stage2_timed_out=True,
                uncovered_lines_count=5,
                worker_log_summary="[OOM-GUARD] retried -j 2\n[WARNING] slow test",
                telemetry_summary="ccache_hit=94.5%, min_mem_avail_mb=2150, peak_cpu_temp_c=79.0, max_load_1m=5.2",
            )
            held_pipe = PipelineResult(
                pr_number=77,
                final_markdown="> **Risk:** High | **Triage:** `help-wanted`\n\nHeld audit body.\n\nTriage: help-wanted\n",
                help_wanted=True,
                ok=True,
                dynamic_result=held_dyn,
                repro_result=ReproVerificationSummary(
                    ran=True,
                    verified_count=1,
                    security_hold=True,
                    security_hold_reasons=("Verified crash",),
                ),
                security_hold=True,
                security_hold_reason="Verified crash",
                security_hold_reasons=("Verified crash",),
            )

            captured_reports: list[PostReviewReport] = []
            captured_dyn_args: list[DynamicVerificationResult | None] = []

            def _spy_real_post_review(cfg_a: Any, **kw: Any) -> PostReviewReport:
                captured_dyn_args.append(kw.get("dynamic_result"))
                # Run the REAL run_post_review_audit with unconfigured backend so deterministic checks + summary execute!
                cfg_det = dc_replace(cfg_a, pipeline=dc_replace(cfg_a.pipeline, post_review_auditor=""))
                rep = real_run_post_review_audit(cfg_det, **kw)
                captured_reports.append(rep)
                return rep

            # 1. _handle_security_hold persists dynamic_summary in private_repros/<hold_id>.json
            #    and runs immediate hold-time QA (since fallback ok=False, post_review_completed remains False so publish retries QA)
            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_spy_real_post_review),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                _dc, _pn, hold_id, _md_path = _handle_security_hold(
                    cfg,
                    source_kind="p2_target_pr",
                    pr_number=77,
                    base_sha=c0,
                    head_sha=c1,
                    title="Held PR 77",
                    url="https://github.com/example-org/example-repo/pull/77",
                    ref_label="example-org/example-repo#77",
                    result=held_pipe,
                    publish_metadata={"pr_number": 77, "head_sha": c1, "base_sha": c0},
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    notifier=notifier,
                    secrets=("ghp_tok_secret",),
                )
            self.assertEqual(len(captured_dyn_args), 1)
            self.assertIs(captured_dyn_args[0], held_dyn)
            saved_bundle = load_private_repro_bundle(cfg.repository.work_dir, hold_id)
            self.assertIn("dynamic_summary", saved_bundle)
            self.assertEqual(saved_bundle["dynamic_summary"]["survivors_count"], 2)
            self.assertFalse(saved_bundle["post_review_completed"])

            # 2. Also persist a legacy bundle WITHOUT dynamic_summary to verify backward compatibility
            legacy_hid = generate_hold_id(pr_number=78, head_sha=c1)
            persist_private_repro_bundle(
                cfg.repository.work_dir,
                hold_id=legacy_hid,
                target_repo=cfg.direct_sync.target_repo,
                source_kind="p2_target_pr",
                pr_number=78,
                head_sha=c1,
                base_sha=c0,
                title="Legacy Held PR 78",
                url="https://github.com/example-org/example-repo/pull/78",
                audit_markdown="> **Risk:** Low | **Triage:** `routine`\n\nLegacy held.\n\nTriage: routine\n",
                help_wanted=False,
                degraded=False,
                security_hold_reasons=("Legacy hold",),
                repro_summary=None,
                publish_metadata={"pr_number": 78, "head_sha": c1, "base_sha": c0},
            )

            embed_posts.clear()
            captured_reports.clear()
            captured_dyn_args.clear()

            with (
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", return_value=501),
                mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_spy_real_post_review),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                all_ok, _ = _execute_publish_held_queue(
                    cfg,
                    cfg.direct_sync,
                    publish_held_requests=[
                        {"hold_id": hold_id, "include_repro": False},
                        {"hold_id": legacy_hid, "include_repro": False},
                    ],
                    target_base_sha=c0,
                    fork_token="ghp_fork",
                    read_token="ghp_fork",
                    get_app_token=lambda: "ghs_app",
                    rest_client=mock.MagicMock(),
                    state=state,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                    notifier=notifier,
                )

            self.assertTrue(all_ok)
            self.assertEqual(len(captured_dyn_args), 2)
            # First bundle had dynamic_summary -> reconstructed & audited
            self.assertIsNotNone(captured_dyn_args[0])
            hygiene_0 = "\n".join(captured_reports[0].hygiene_findings)
            self.assertIn("2 surviving mutant(s)", hygiene_0)
            self.assertIn("[OOM-GUARD]", hygiene_0)
            self.assertIn("[WARNING]", hygiene_0)
            self.assertIn("min_mem_avail_mb=2150", captured_reports[0].summary_markdown)
            # Discord embed for PR #77 also includes reconstructed dynamic summary + worker health
            self.assertGreaterEqual(len(embed_posts), 1)
            embed0_json = json.dumps(embed_posts[0][1])
            self.assertIn("build OK; ctest 15/15; mutation 2 survivors", embed0_json)
            self.assertIn("min_mem_avail_mb=2150", embed0_json)
            # Legacy bundle had no dynamic_summary -> dynamic_result is None, still succeeds cleanly
            self.assertIsNone(captured_dyn_args[1])

    def test_security_hold_immediate_post_review_qa_and_publish_deduplication(self) -> None:
        from dataclasses import replace as dc_replace

        from bitcoin_review_bot.direct_sync import (
            _execute_publish_held_queue,
            _handle_security_hold,
        )
        from bitcoin_review_bot.models import ReproFindingResult, ReproVerificationSummary
        from bitcoin_review_bot.repro_verify import load_private_repro_bundle

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int f() { return 1; }\n"}, "Head")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            cfg = dc_replace(
                base_cfg,
                pipeline=dc_replace(base_cfg.pipeline, post_review_auditor="agy_cli"),
            )
            assert cfg.direct_sync is not None
            st_path = state_file_path(cfg.repository.work_dir)
            state: dict[str, Any] = {}
            notifier = DiscordWebhookNotifier("", http_post_fn=lambda *a, **k: 204, sleep_fn=lambda _: None)

            def _make_pipe(pr_num: int) -> PipelineResult:
                return PipelineResult(
                    pr_number=pr_num,
                    final_markdown=f"> **Risk:** High | **Triage:** `help-wanted`\n\nHeld PR #{pr_num}.\n\nTriage: help-wanted\n",
                    help_wanted=True,
                    ok=True,
                    repro_result=ReproVerificationSummary(
                        ran=True,
                        verified_count=1,
                        security_hold=True,
                        security_hold_reasons=("UBSan crash",),
                        results=(
                            ReproFindingResult(
                                finding_title="UBSan crash",
                                severity="Bug",
                                mode="boost_unit",
                                test_code="BOOST_CHECK(false);",
                                outcome="REPRODUCED_REGRESSION",
                                security_sensitive=True,
                                security_reason="UBSan crash",
                            ),
                        ),
                    ),
                    security_hold=True,
                    security_hold_reason="UBSan crash",
                    security_hold_reasons=("UBSan crash",),
                )

            qa_calls: list[dict[str, Any]] = []
            qa_path = cfg.repository.work_dir / "post_reviews" / "qa_report.md"

            def _ok_post_review(_cfg: Any, **kw: Any) -> PostReviewReport:
                qa_calls.append(dict(kw))
                return PostReviewReport(
                    ok=True,
                    verdict="good",
                    summary_markdown="GOOD",
                    backend_name="agy_cli",
                    report_path=qa_path,
                )

            with (
                mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_ok_post_review),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                _, _, hid1, _ = _handle_security_hold(
                    cfg,
                    source_kind="p2_target_pr",
                    pr_number=101,
                    base_sha=c0,
                    head_sha=c1,
                    title="PR 101",
                    url="https://github.com/example-org/example-repo/pull/101",
                    ref_label="example-org/example-repo#101",
                    result=_make_pipe(101),
                    publish_metadata={"pr_number": 101, "head_sha": c1, "base_sha": c0},
                    state=state,
                    state_path=st_path,
                    daily_count=0,
                    processed_new=0,
                    notifier=notifier,
                    secrets=(),
                )
                _, _, hid2, _ = _handle_security_hold(
                    cfg,
                    source_kind="p2_target_pr",
                    pr_number=102,
                    base_sha=c0,
                    head_sha=c1,
                    title="PR 102",
                    url="https://github.com/example-org/example-repo/pull/102",
                    ref_label="example-org/example-repo#102",
                    result=_make_pipe(102),
                    publish_metadata={"pr_number": 102, "head_sha": c1, "base_sha": c0},
                    state=state,
                    state_path=st_path,
                    daily_count=1,
                    processed_new=1,
                    notifier=notifier,
                    secrets=(),
                )

            self.assertEqual(len(qa_calls), 2)
            self.assertEqual(qa_calls[0]["action"], "held")
            self.assertEqual(qa_calls[0]["mode"], "p2_target_pr")
            self.assertIsNotNone(qa_calls[0]["pipeline_result"])

            b1 = load_private_repro_bundle(cfg.repository.work_dir, hid1)
            b2 = load_private_repro_bundle(cfg.repository.work_dir, hid2)
            self.assertTrue(b1["post_review_completed"])
            self.assertEqual(b1["post_review_report_path"], str(qa_path))
            self.assertTrue(b2["post_review_completed"])

            # Release hid1 without --include-repro (skip QA) and hid2 with --include-repro (re-run QA)
            qa_calls.clear()
            with (
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels", return_value=701),
                mock.patch("bitcoin_review_bot.direct_sync.run_post_review_audit", side_effect=_ok_post_review),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_pub, _ = _execute_publish_held_queue(
                    cfg,
                    cfg.direct_sync,
                    publish_held_requests=[
                        {"hold_id": hid1, "include_repro": False},
                        {"hold_id": hid2, "include_repro": True},
                    ],
                    target_base_sha=c0,
                    fork_token="ghp_f",
                    read_token="ghp_f",
                    get_app_token=lambda: "ghs_a",
                    rest_client=mock.MagicMock(),
                    state=state,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                    notifier=notifier,
                )
            self.assertTrue(ok_pub)
            self.assertEqual(len(qa_calls), 1)
            self.assertEqual(qa_calls[0]["pr_number"], 102)
            self.assertIn("<summary>Verified Repro", qa_calls[0]["posted_review"])

    def test_dismiss_held_queue_p0a_multi_hold_delete_bundle_and_cap_bypass(self) -> None:
        from dataclasses import replace as dc_replace

        from bitcoin_review_bot.direct_sync import (
            _execute_dismiss_held_queue,
            _has_active_security_hold,
            _pin_held_commit,
            dismiss_held_queue_path,
            enqueue_dismiss_held,
            enqueue_publish_held,
            load_dismiss_held_queue,
            load_publish_held_queue,
        )
        from bitcoin_review_bot.fs_utils import is_symlink_or_reparse
        from bitcoin_review_bot.repro_verify import (
            generate_hold_id,
            load_private_repro_bundle,
            persist_private_repro_bundle,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int f() { return 1; }\n"}, "Head")
            run_git(["update-ref", "refs/remotes/upstream/master", c0], cwd=clone_dir)
            run_git(["update-ref", "refs/remotes/target/master", c0], cwd=clone_dir)

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            base_cfg = load_config(cfg_path)
            assert base_cfg.direct_sync is not None
            cfg = dc_replace(
                base_cfg,
                direct_sync=dc_replace(
                    base_cfg.direct_sync,
                    max_reviews_per_day=1,
                    review_target_prs=False,
                    cleanup_fork_branches=False,
                ),
            )
            st_path = state_file_path(cfg.repository.work_dir)
            work_dir = cfg.repository.work_dir

            # Create two active holds on PR #122 (multi-hold), plus one hold with deleted bundle on PR #123,
            # plus one already-published hold on PR #124.
            hid_1 = generate_hold_id(pr_number=122, head_sha=c1)
            hid_2 = generate_hold_id(pr_number=122, head_sha=c1)
            hid_no_bundle = generate_hold_id(pr_number=123, head_sha=c1)
            hid_published = generate_hold_id(pr_number=124, head_sha=c1)

            for hid, pr_n in ((hid_1, 122), (hid_2, 122), (hid_published, 124)):
                persist_private_repro_bundle(
                    work_dir,
                    hold_id=hid,
                    target_repo="example-org/example-repo",
                    source_kind="p0_manual_rereview",
                    pr_number=pr_n,
                    head_sha=c1,
                    base_sha=c0,
                    title=f"PR #{pr_n}",
                    url=f"https://github.com/example-org/example-repo/pull/{pr_n}",
                    audit_markdown="Held body\n",
                    help_wanted=False,
                    degraded=False,
                    security_hold_reasons=("Synthetic UBSan",),
                    repro_summary=None,
                    publish_metadata={"pr_number": pr_n, "head_sha": c1},
                )
            _pin_held_commit(clone_dir, hid_1, c1)
            _pin_held_commit(clone_dir, hid_2, c1)
            _pin_held_commit(clone_dir, hid_no_bundle, c1)

            # Mark hid_published as published in bundle
            pub_json = work_dir / "private_repros" / f"{hid_published}.json"
            pub_data = json.loads(pub_json.read_text(encoding="utf-8"))
            pub_data["published"] = True
            pub_data["published_at_utc"] = "2026-12-26T00:00:00Z"
            pub_json.write_text(json.dumps(pub_data), encoding="utf-8")

            # Also seed cli_held_reviews.json for PR #122
            (work_dir / "cli_held_reviews.json").write_text(
                json.dumps({"122": {"pr_number": 122, "head_sha": c1, "hold_id": hid_2, "created_at_utc": "2026-12-26T00:00:00Z"}}),
                encoding="utf-8",
            )

            init_state = {
                "last_seen_sha": c0,
                "last_target_base_sha": c0,
                "daily_reviews": {"date": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "count": 1},  # AT CAP!
                "pr_reviews": {
                    "122": {"count": 2, "last_head_sha": c1, "last_comment_id": 9991, "security_hold": True},
                    "123": {"count": 1, "last_head_sha": c1, "last_comment_id": 9992, "security_hold": True},
                },
                "held_security_reviews": [
                    {
                        "hold_id": hid_1,
                        "source_kind": "p0_manual_rereview",
                        "pr_number": 122,
                        "base_sha": c0,
                        "head_sha": c1,
                        "title": "PR #122 hold 1",
                        "security_hold_reason": "UBSan 1",
                        "published": False,
                    },
                    {
                        "hold_id": hid_2,
                        "source_kind": "p0_manual_rereview",
                        "pr_number": 122,
                        "base_sha": c0,
                        "head_sha": c1,
                        "title": "PR #122 hold 2",
                        "security_hold_reason": "UBSan 2",
                        "published": False,
                    },
                    {
                        "hold_id": hid_no_bundle,
                        "source_kind": "p2_target_pr",
                        "pr_number": 123,
                        "base_sha": c0,
                        "head_sha": c1,
                        "title": "PR #123 deleted bundle",
                        "security_hold_reason": "Old hold",
                        "published": False,
                    },
                    {
                        "hold_id": hid_published,
                        "source_kind": "p2_target_pr",
                        "pr_number": 124,
                        "base_sha": c0,
                        "head_sha": c1,
                        "title": "PR #124 published",
                        "security_hold_reason": "Published",
                        "published": True,
                        "published_at_utc": "2026-12-26T00:00:00Z",
                    },
                ],
            }
            save_direct_sync_state(st_path, init_state)

            # Validation errors: invalid ID, missing ID, already-published ID
            with self.assertRaises(ValueError):
                enqueue_dismiss_held(work_dir, "../escape")
            with self.assertRaises(FileNotFoundError):
                enqueue_dismiss_held(work_dir, generate_hold_id(pr_number=999, head_sha=c1))
            with self.assertRaises(ValueError):
                enqueue_dismiss_held(work_dir, hid_published)

            # Enqueue conflicting publish-held + dismiss-held on hid_1: dismiss strips publish-held!
            enqueue_publish_held(work_dir, hid_1, include_repro=False)
            self.assertEqual(len(load_publish_held_queue(work_dir)), 1)
            enqueue_dismiss_held(work_dir, hid_1, delete_bundle=False, reason="Synthetic NodeId UBSan")
            self.assertEqual(load_publish_held_queue(work_dir), [])
            self.assertEqual(len(load_dismiss_held_queue(work_dir)), 1)

            # Dry-run leaves everything untouched
            env = {"GH_TOKEN": "ghp_fork_tok", "BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_dry = run_direct_sync_cycle(cfg, dry_run=True)
            self.assertTrue(ok_dry)
            self.assertEqual(len(load_dismiss_held_queue(work_dir)), 1)
            self.assertFalse(load_private_repro_bundle(work_dir, hid_1)["dismissed"])

            # Live cycle AT DAILY CAP and IDLE (review_target_prs=False, 0 upstream commits):
            # Dismisses hid_1 ONLY -> PR #122 STILL keeps security_hold=True because hid_2 is still active!
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_d1 = run_direct_sync_cycle(
                    cfg,
                    pipeline_runner=lambda *a, **k: self.fail("dismiss-held must spend 0 pipeline calls"),
                )
            self.assertTrue(ok_d1)
            self.assertEqual(load_dismiss_held_queue(work_dir), [])
            self.assertFalse(dismiss_held_queue_path(work_dir).exists())

            st_after_1 = load_direct_sync_state(st_path)
            # Daily cap not incremented by dismissal
            self.assertEqual(st_after_1["daily_reviews"]["count"], 1)
            # Multi-hold invariant: PR #122 still has security_hold=True because hid_2 is active!
            self.assertTrue(st_after_1["pr_reviews"]["122"]["security_hold"])
            self.assertTrue(_has_active_security_hold(st_after_1, pr_number=122))
            self.assertTrue((work_dir / "cli_held_reviews.json").is_file())
            # hid_1 marked dismissed in both state & bundle, and ref unpinned
            b1_after = load_private_repro_bundle(work_dir, hid_1)
            self.assertTrue(b1_after["dismissed"])
            self.assertEqual(b1_after["dismiss_reason"], "Synthetic NodeId UBSan")
            self.assertTrue(bool(b1_after["dismissed_at_utc"]))
            self.assertNotEqual(
                run_git(["show-ref", "--verify", f"refs/review-bot/held/{hid_1}"], cwd=clone_dir, check=False).returncode,
                0,
            )

            # Now dismiss hid_2 WITH --delete-bundle AND hid_no_bundle (whose bundle files don't exist)
            # Also re-add hid_2 to publish_held_queue directly to test same-cycle in-memory filter!
            enqueue_dismiss_held(work_dir, hid_2, delete_bundle=True, reason="Second hold dismissed")
            enqueue_dismiss_held(work_dir, hid_no_bundle, delete_bundle=False, reason="Bundle already gone")
            enqueue_publish_held(work_dir, hid_2, include_repro=False)

            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch("bitcoin_review_bot.direct_sync._ensure_sync_clone", return_value=(c0, c0)),
                mock.patch("bitcoin_review_bot.direct_sync._load_recent_target_prs", return_value=[]),
                mock.patch("bitcoin_review_bot.direct_sync.GitHubClient._rest_request", return_value=(200, "[]")),
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels") as m_never_pub,
                mock.patch("sys.stdout", io.StringIO()),
            ):
                ok_d2 = run_direct_sync_cycle(cfg)
            self.assertTrue(ok_d2)
            m_never_pub.assert_not_called()
            self.assertEqual(load_publish_held_queue(work_dir), [])
            self.assertEqual(load_dismiss_held_queue(work_dir), [])

            st_after_2 = load_direct_sync_state(st_path)
            # PR #122 & PR #123 security_hold cleared, preserving last_head_sha, last_comment_id, and count!
            self.assertNotIn("security_hold", st_after_2["pr_reviews"]["122"])
            self.assertEqual(st_after_2["pr_reviews"]["122"]["last_head_sha"], c1)
            self.assertEqual(st_after_2["pr_reviews"]["122"]["last_comment_id"], 9991)
            self.assertEqual(st_after_2["pr_reviews"]["122"]["count"], 2)
            self.assertFalse(_has_active_security_hold(st_after_2, pr_number=122))
            self.assertNotIn("security_hold", st_after_2["pr_reviews"]["123"])
            self.assertFalse(_has_active_security_hold(st_after_2, pr_number=123))
            self.assertFalse((work_dir / "cli_held_reviews.json").exists())
            # --delete-bundle deleted both .json and .md for hid_2
            self.assertFalse((work_dir / "private_repros" / f"{hid_2}.json").exists())
            self.assertFalse((work_dir / "private_repros" / f"{hid_2}.md").exists())
            self.assertNotEqual(
                run_git(["show-ref", "--verify", f"refs/review-bot/held/{hid_2}"], cwd=clone_dir, check=False).returncode,
                0,
            )
            self.assertNotEqual(
                run_git(["show-ref", "--verify", f"refs/review-bot/held/{hid_no_bundle}"], cwd=clone_dir, check=False).returncode,
                0,
            )

            # Symlink rejection when delete_bundle=True (mock is_symlink_or_reparse for cross-platform determinism)
            hid_sym = generate_hold_id(pr_number=125, head_sha=c1)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hid_sym,
                target_repo="example-org/example-repo",
                source_kind="p2_target_pr",
                pr_number=125,
                head_sha=c1,
                base_sha=c0,
                title="PR #125",
                url="",
                audit_markdown="body",
                help_wanted=False,
                degraded=False,
                security_hold_reasons=("sec",),
                repro_summary=None,
                publish_metadata={"pr_number": 125},
            )
            sym_md = work_dir / "private_repros" / f"{hid_sym}.md"
            real_is_sym = is_symlink_or_reparse
            with (
                mock.patch(
                    "bitcoin_review_bot.direct_sync.is_symlink_or_reparse",
                    side_effect=lambda p: True if Path(p) == sym_md else real_is_sym(Path(p)),
                ),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                sym_ok, sym_dismissed = _execute_dismiss_held_queue(
                    cfg,
                    dismiss_held_requests=[{"hold_id": hid_sym, "delete_bundle": True, "reason": "sym"}],
                    state=st_after_2,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                )
            self.assertFalse(sym_ok)
            self.assertEqual(sym_dismissed, set())
            self.assertTrue(sym_md.exists())

    def test_cancel_manual_rereview_and_list_held_snapshot_report(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            cancel_manual_rereview,
            collect_held_and_queues_snapshot,
            enqueue_dismiss_held,
            enqueue_manual_rereview,
            enqueue_publish_held,
            format_held_and_queues_report,
            load_manual_rereview_queue,
        )
        from bitcoin_review_bot.repro_verify import generate_hold_id, persist_private_repro_bundle

        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            work_dir.mkdir(parents=True, exist_ok=True)

            # Empty snapshot must be strictly read-only (does not create queues.lock!)
            empty_snap = collect_held_and_queues_snapshot(work_dir)
            self.assertEqual(empty_snap["active_holds_count"], 0)
            self.assertEqual(empty_snap["total_holds_count"], 0)
            self.assertFalse((work_dir / "queues.lock").exists())
            empty_txt = format_held_and_queues_report(empty_snap)
            self.assertIn("Held Security Reviews (active: 0; active=0, total=0):", empty_txt)
            self.assertIn("(none)", empty_txt)

            # cancel_manual_rereview: single PR, missing PR, --all, validation
            enqueue_manual_rereview(work_dir, 10)
            enqueue_manual_rereview(work_dir, 20, allow_dynamic=False)
            enqueue_manual_rereview(work_dir, 30)

            removed1, rem1 = cancel_manual_rereview(work_dir, 20)
            self.assertEqual(removed1, [20])
            self.assertEqual(rem1, [10, 30])

            removed_missing, rem_missing = cancel_manual_rereview(work_dir, 999)
            self.assertEqual(removed_missing, [])
            self.assertEqual(rem_missing, [10, 30])

            removed_all, rem_all = cancel_manual_rereview(work_dir, cancel_all=True)
            self.assertEqual(removed_all, [10, 30])
            self.assertEqual(rem_all, [])
            self.assertEqual(load_manual_rereview_queue(work_dir), [])

            with self.assertRaises(ValueError):
                cancel_manual_rereview(work_dir, 10, cancel_all=True)
            with self.assertRaises(ValueError):
                cancel_manual_rereview(work_dir, None, cancel_all=False)

            # Populate holds (1 active, 1 dismissed, 1 published) + all 3 queues and inspect snapshot
            sha = "a" * 40
            hid_active = generate_hold_id(pr_number=122, head_sha=sha)
            hid_dismissed = generate_hold_id(pr_number=123, head_sha=sha)
            hid_pub = generate_hold_id(pr_number=124, head_sha=sha)

            persist_private_repro_bundle(
                work_dir,
                hold_id=hid_active,
                target_repo="o/r",
                source_kind="p0_manual_rereview",
                pr_number=122,
                head_sha=sha,
                base_sha="b" * 40,
                title="Active PR 122",
                url="",
                audit_markdown="secret audit body",
                help_wanted=False,
                degraded=False,
                security_hold_reasons=("UBSan NodeId",),
                repro_summary=None,
                publish_metadata={"pr_number": 122},
            )
            save_direct_sync_state(
                state_file_path(work_dir),
                {
                    "pr_reviews": {"122": {"count": 1, "last_head_sha": sha, "security_hold": True}},
                    "held_security_reviews": [
                        {
                            "hold_id": hid_active,
                            "source_kind": "p0_manual_rereview",
                            "pr_number": 122,
                            "head_sha": sha,
                            "title": "Active PR 122",
                            "security_hold_reason": "UBSan NodeId",
                            "published": False,
                            "dismissed": False,
                        },
                        {
                            "hold_id": hid_dismissed,
                            "source_kind": "p2_target_pr",
                            "pr_number": 123,
                            "head_sha": sha,
                            "title": "Dismissed PR 123",
                            "published": False,
                            "dismissed": True,
                            "dismiss_reason": "False positive",
                        },
                        {
                            "hold_id": hid_pub,
                            "source_kind": "p1_upstream",
                            "pr_number": None,
                            "head_sha": sha,
                            "title": "Published upstream",
                            "published": True,
                        },
                    ],
                },
            )
            enqueue_manual_rereview(work_dir, 55, head_sha=sha)
            enqueue_dismiss_held(work_dir, hid_active, reason="Dismiss active")
            # Queue publish on a separate active hold to verify all 3 queues appear
            hid_active2 = generate_hold_id(pr_number=125, head_sha=sha)
            persist_private_repro_bundle(
                work_dir,
                hold_id=hid_active2,
                target_repo="o/r",
                source_kind="p2_target_pr",
                pr_number=125,
                head_sha=sha,
                base_sha="b" * 40,
                title="Active PR 125",
                url="",
                audit_markdown="body",
                help_wanted=False,
                degraded=False,
                security_hold_reasons=("Crash",),
                repro_summary=None,
                publish_metadata={"pr_number": 125},
            )
            enqueue_publish_held(work_dir, hid_active2, include_repro=True)

            active_snap = collect_held_and_queues_snapshot(work_dir, include_all=False)
            self.assertEqual(active_snap["active_holds_count"], 2)
            self.assertEqual(active_snap["total_holds_count"], 4)
            self.assertEqual(len(active_snap["holds"]), 2)
            self.assertEqual(active_snap["pr_security_hold_flags"], [122])
            self.assertEqual(len(active_snap["queues"]["dismiss_held"]), 1)
            self.assertEqual(len(active_snap["queues"]["publish_held"]), 1)
            self.assertEqual(len(active_snap["queues"]["manual_rereview"]), 1)

            all_snap = collect_held_and_queues_snapshot(work_dir, include_all=True)
            self.assertEqual(len(all_snap["holds"]), 4)
            statuses = {h["hold_id"]: h["status"] for h in all_snap["holds"]}
            self.assertEqual(statuses[hid_active], "active")
            self.assertEqual(statuses[hid_active2], "active")
            self.assertEqual(statuses[hid_dismissed], "dismissed")
            self.assertEqual(statuses[hid_pub], "published")

            report_txt = format_held_and_queues_report(all_snap, include_all=True)
            self.assertIn(hid_active, report_txt)
            self.assertIn("pending=dismiss", report_txt)
            self.assertIn("pending=publish", report_txt)
            self.assertIn("False positive", report_txt)
            self.assertIn("PR #55", report_txt)
            self.assertIn("Active PR security_hold flags", report_txt)
            # Never leaks audit markdown body into snapshot or report
            self.assertNotIn("secret audit body", json.dumps(all_snap))
            self.assertNotIn("secret audit body", report_txt)

            # Malformed JSON inside private_repros/ must be skipped cleanly alongside valid bundles
            bad_hid = generate_hold_id(pr_number=129, head_sha=sha)
            (work_dir / "private_repros" / f"{bad_hid}.json").write_text("{not valid json", encoding="utf-8")
            snap_with_bad = collect_held_and_queues_snapshot(work_dir, include_all=True)
            self.assertEqual(snap_with_bad["total_holds_count"], 4)

    def test_dismiss_preserves_distinct_cli_hold_blocks_republish_and_handles_p1_upstream(self) -> None:
        from bitcoin_review_bot.direct_sync import (
            _execute_dismiss_held_queue,
            _execute_publish_held_queue,
            _has_active_security_hold,
            enqueue_dismiss_held,
            enqueue_publish_held,
        )
        from bitcoin_review_bot.repro_verify import (
            generate_hold_id,
            load_private_repro_bundle,
            persist_private_repro_bundle,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")
            clone_dir = root / "clone"
            c0 = _init_repo(clone_dir, {"src/a.cpp": "int f() { return 0; }\n"}, "Base")
            c1 = _commit(clone_dir, {"src/a.cpp": "int f() { return 1; }\n"}, "Head")
            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            work_dir = cfg.repository.work_dir
            work_dir.mkdir(parents=True, exist_ok=True)
            st_path = state_file_path(work_dir)

            hid_state = generate_hold_id(pr_number=122, head_sha=c1)
            hid_cli_only = generate_hold_id(pr_number=122, head_sha=c1)
            hid_p1 = generate_hold_id(pr_number=None, head_sha=c1)

            for hid, skind, pr_n in (
                (hid_state, "p2_target_pr", 122),
                (hid_p1, "p1_upstream", None),
            ):
                persist_private_repro_bundle(
                    work_dir,
                    hold_id=hid,
                    target_repo="example-org/example-repo",
                    source_kind=skind,
                    pr_number=pr_n,
                    head_sha=c1,
                    base_sha=c0,
                    title=f"Hold {hid}",
                    url="",
                    audit_markdown="Held review\n",
                    help_wanted=False,
                    degraded=False,
                    security_hold_reasons=("UBSan",),
                    repro_summary=None,
                    publish_metadata={"pr_number": pr_n, "head_sha": c1} if pr_n else {"head_sha": c1},
                )

            # Distinct active CLI hold on PR #122 (NOT in direct_sync_state.json)
            (work_dir / "cli_held_reviews.json").write_text(
                json.dumps(
                    {
                        "122": {
                            "pr_number": 122,
                            "head_sha": c1,
                            "hold_id": hid_cli_only,
                            "created_at_utc": "2026-12-27T00:00:00Z",
                        }
                    }
                ),
                encoding="utf-8",
            )
            state: dict[str, Any] = {
                "pr_reviews": {"122": {"count": 1, "last_head_sha": c1, "security_hold": True}},
                "held_security_reviews": [
                    {
                        "hold_id": hid_state,
                        "source_kind": "p2_target_pr",
                        "pr_number": 122,
                        "base_sha": c0,
                        "head_sha": c1,
                        "published": False,
                        "dismissed": False,
                    },
                    {
                        "hold_id": hid_p1,
                        "source_kind": "p1_upstream",
                        "pr_number": None,
                        "base_sha": c0,
                        "head_sha": c1,
                        "published": False,
                        "dismissed": False,
                    },
                ],
            }
            save_direct_sync_state(st_path, state)
            self.assertTrue(_has_active_security_hold(state, upstream_sha=c1))

            # 1. Dismiss hid_state -> MUST preserve distinct hid_cli_only in cli_held_reviews.json AND PR #122 security_hold!
            with mock.patch("sys.stdout", io.StringIO()):
                ok_1, dismissed_1 = _execute_dismiss_held_queue(
                    cfg,
                    dismiss_held_requests=[
                        {"hold_id": hid_state, "delete_bundle": False, "reason": "Dismiss state hold"},
                        {"hold_id": hid_p1, "delete_bundle": False, "reason": "Dismiss p1 commit hold"},
                    ],
                    state=state,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                )
            self.assertTrue(ok_1)
            self.assertEqual(dismissed_1, {hid_state, hid_p1})
            self.assertTrue((work_dir / "cli_held_reviews.json").is_file())
            self.assertEqual(
                json.loads((work_dir / "cli_held_reviews.json").read_text(encoding="utf-8"))["122"]["hold_id"],
                hid_cli_only,
            )
            st1 = load_direct_sync_state(st_path)
            self.assertTrue(st1["pr_reviews"]["122"]["security_hold"])
            self.assertFalse(_has_active_security_hold(st1, upstream_sha=c1))
            orig_dismiss_ts = load_private_repro_bundle(work_dir, hid_state)["dismissed_at_utc"]
            self.assertTrue(bool(orig_dismiss_ts))

            # 2. Already-dismissed hold MUST be rejected by BOTH enqueue_publish_held AND _execute_publish_held_queue!
            with self.assertRaises(ValueError):
                enqueue_publish_held(work_dir, hid_state, include_repro=False)

            notifier = DiscordWebhookNotifier("", http_post_fn=lambda *a, **k: 204, sleep_fn=lambda _: None)
            with (
                mock.patch("bitcoin_review_bot.direct_sync._post_target_pr_review_and_labels") as m_pub,
                mock.patch("sys.stderr", io.StringIO()),
            ):
                ok_pub, _ = _execute_publish_held_queue(
                    cfg,
                    cfg.direct_sync,
                    publish_held_requests=[{"hold_id": hid_state, "include_repro": False}],
                    target_base_sha=c0,
                    fork_token="ghp_f",
                    read_token="ghp_f",
                    get_app_token=lambda: "ghs_a",
                    rest_client=mock.MagicMock(),
                    state=state,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                    notifier=notifier,
                )
            self.assertFalse(ok_pub)
            m_pub.assert_not_called()

            # 3. Enqueue & dismiss CLI-only hold hid_cli_only -> clears cli_held_reviews.json AND PR #122 security_hold!
            #    Also re-dismiss hid_state with delete_bundle=True -> preserves original dismissed_at_utc in state!
            enqueue_dismiss_held(work_dir, hid_cli_only, reason="Dismiss CLI hold")
            with mock.patch("sys.stdout", io.StringIO()):
                ok_2, dismissed_2 = _execute_dismiss_held_queue(
                    cfg,
                    dismiss_held_requests=[
                        {"hold_id": hid_cli_only, "delete_bundle": False, "reason": "Dismiss CLI hold"},
                        {"hold_id": hid_state, "delete_bundle": True, "reason": "Cleanup archive"},
                    ],
                    state=state,
                    state_path=st_path,
                    dry_run=False,
                    secrets=(),
                )
            self.assertTrue(ok_2)
            self.assertEqual(dismissed_2, {hid_cli_only, hid_state})
            self.assertFalse((work_dir / "cli_held_reviews.json").exists())
            st2 = load_direct_sync_state(st_path)
            self.assertNotIn("security_hold", st2["pr_reviews"]["122"])
            self.assertFalse((work_dir / "private_repros" / f"{hid_state}.json").exists())
            self.assertEqual(st2["held_security_reviews"][0]["dismissed_at_utc"], orig_dismiss_ts)

    def test_idempotent_comment_and_pr_posting_prevents_duplicates_on_5xx_and_resume(self) -> None:
        from bitcoin_review_bot.direct_sync import _post_upstream_pr_comment_and_labels

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pem = root / "secrets" / "github-app.pem"
            pem.parent.mkdir(parents=True, exist_ok=True)
            pem.write_text("dummy", encoding="utf-8")

            cfg_path = _write_direct_cfg(
                root,
                upstream_url="https://github.com/bitcoin/bitcoin.git",
                target_url="https://github.com/example-org/example-repo.git",
                fork_url="https://github.com/example-user/example-workflow.git",
                pem_path=pem,
            )
            cfg = load_config(cfg_path)
            assert cfg.direct_sync is not None
            ds = cfg.direct_sync
            rest_client = GitHubClient(ds.target_repo, token_env="GH_TOKEN", retry_backoff_s=0.0)

            # 1. PR #164 regression: upstream POST /comments returns 502 AFTER GitHub persisted comment ->
            #    verifies via GET /comments?since=..., skips duplicate POST, records bot_user_id, and attaches labels!
            state_1: dict[str, Any] = {}
            calls_1: list[tuple[str, str, Any]] = []

            def _rest_landed_after_502(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                calls_1.append((method, path, payload))
                if method == "POST" and path == "/repos/example-org/example-repo/issues/164/comments":
                    raise GitHubClientError("GitHub HTTP 502: Bad Gateway")
                if method == "GET" and "/issues/164/comments?" in path:
                    self.assertIn("since=", path)
                    return 200, json.dumps(
                        [
                            {
                                "id": 8293004502,
                                "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                                "body": "Annual copyright year bump review\r\nTriage: routine",
                            }
                        ]
                    )
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_landed_after_502),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                cid_1 = _post_upstream_pr_comment_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_num=164,
                    audit_markdown="Annual copyright year bump review\nTriage: routine\n",
                    help_wanted=False,
                    upstream_labels=[{"name": "Docs", "color": "0075ca", "description": "Docs"}],
                    state=state_1,
                )

            self.assertEqual(cid_1, 8293004502)
            self.assertEqual(state_1.get("bot_user_id"), 555)
            self.assertEqual(state_1.get("bot_login"), "auditbob[bot]")
            self.assertEqual(sum(1 for m, p, _ in calls_1 if m == "POST" and p.endswith("/issues/164/comments")), 1)
            label_posts_1 = [pl for m, p, pl in calls_1 if m == "POST" and p.endswith("/issues/164/labels")]
            self.assertEqual(len(label_posts_1), 1)
            self.assertEqual(label_posts_1[0]["labels"], ["Docs", "audited"])

            # 2. Upstream POST /comments returns 502 BEFORE commit (GET returns []) -> retries once and succeeds;
            #    human spoofed comment with identical body is IGNORED (must not suppress bot post).
            calls_2: list[tuple[str, str]] = []
            post_2_attempts = 0

            def _rest_absent_and_spoof_ignored(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                nonlocal post_2_attempts
                calls_2.append((method, path))
                if method == "POST" and path.endswith("/issues/165/comments"):
                    post_2_attempts += 1
                    if post_2_attempts == 1:
                        raise GitHubClientError("GitHub HTTP 502: Bad Gateway")
                    return 201, json.dumps({"id": 8293009999, "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"}})
                if method == "GET" and "/issues/165/comments?" in path:
                    return 200, json.dumps(
                        [
                            # Spoofed by human user -> MUST be ignored
                            {"id": 1001, "user": {"id": 999, "login": "attacker", "type": "User"}, "body": "Fresh review"},
                            # Different bot ID when state already knows bot_user_id=555 -> MUST be ignored
                            {"id": 1002, "user": {"id": 777, "login": "other[bot]", "type": "Bot"}, "body": "Fresh review"},
                        ]
                    )
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_absent_and_spoof_ignored),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                cid_2 = _post_upstream_pr_comment_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_num=165,
                    audit_markdown="Fresh review",
                    help_wanted=False,
                    upstream_labels=[],
                    state={"bot_user_id": 555, "bot_login": "auditbob[bot]"},
                )
            self.assertEqual(cid_2, 8293009999)
            self.assertEqual(post_2_attempts, 2)

            # 3. Uncertain GET (503) after POST 502 -> FAIL CLOSED (no blind duplicate POST!)
            uncertain_posts = 0

            def _rest_uncertain_get(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                nonlocal uncertain_posts
                if method == "POST" and path.endswith("/issues/166/comments"):
                    uncertain_posts += 1
                    raise GitHubClientError("GitHub HTTP 502: Bad Gateway")
                if method == "GET" and "/issues/166/comments?" in path:
                    raise GitHubClientError("GitHub HTTP 503: Service Unavailable")
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_uncertain_get),
            ):
                with self.assertRaises(GitHubClientError):
                    _post_upstream_pr_comment_and_labels(
                        cfg,
                        ds,
                        app_token="ghs_tok",
                        rest_client=rest_client,
                        pr_num=166,
                        audit_markdown="Uncertain review",
                        help_wanted=False,
                        upstream_labels=[],
                        state={"bot_user_id": 555},
                    )
            self.assertEqual(uncertain_posts, 1)

            # 4. Target PR review (_post_target_pr_review_and_labels):
            #    4a) Older review with SAME marker (pr=122 head=aaaaaaaaaaaa) but different body MUST NOT match!
            #    4b) New review persisted before network TimeoutError -> recovers new ID, skips 2nd POST, collapses prior #500!
            head_sha = "a" * 40
            marker = f"<!-- review-bot-review pr=122 head={head_sha[:12]} -->\n"
            p2_4a_posts = 0

            def _rest_p2_same_marker_old_body(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                nonlocal p2_4a_posts
                if method == "POST" and path.endswith("/issues/122/comments"):
                    p2_4a_posts += 1
                    if p2_4a_posts == 1:
                        raise GitHubClientError("GitHub network error (TimeoutError: timed out)")
                    return 201, json.dumps({"id": 501, "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"}})
                if method == "GET" and "/issues/122/comments?" in path:
                    return 200, json.dumps(
                        [
                            {
                                "id": 500,
                                "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                                "body": marker + "Old review from yesterday",
                            }
                        ]
                    )
                if method == "GET" and path.endswith("/issues/comments/500"):
                    return 200, json.dumps(
                        {
                            "id": 500,
                            "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                            "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/122",
                            "body": marker + "Old review from yesterday",
                        }
                    )
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_p2_same_marker_old_body),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                cid_4a = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_number=122,
                    audit_markdown="Brand new re-review",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha=head_sha,
                    prior_comment_id=500,
                    collapse_prior=True,
                    state={"bot_user_id": 555},
                )
            self.assertEqual(cid_4a, 501)
            self.assertEqual(p2_4a_posts, 2)

            p2_4b_calls: list[tuple[str, str]] = []

            def _rest_p2_landed_before_timeout(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                p2_4b_calls.append((method, path))
                if method == "POST" and path.endswith("/issues/122/comments"):
                    raise GitHubClientError("GitHub network error (TimeoutError: timed out)")
                if method == "GET" and "/issues/122/comments?" in path:
                    return 200, json.dumps(
                        [
                            {
                                "id": 500,
                                "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                                "body": marker + "Old review from yesterday",
                            },
                            {
                                "id": 502,
                                "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                                "body": marker + "Brand new re-review",
                            },
                        ]
                    )
                if method == "GET" and path.endswith("/issues/comments/500"):
                    return 200, json.dumps(
                        {
                            "id": 500,
                            "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                            "issue_url": "https://api.github.com/repos/example-org/example-repo/issues/122",
                            "body": marker + "Old review from yesterday",
                        }
                    )
                return 200, "{}"

            with (
                mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_p2_landed_before_timeout),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                cid_4b = _post_target_pr_review_and_labels(
                    cfg,
                    ds,
                    app_token="ghs_tok",
                    rest_client=rest_client,
                    pr_number=122,
                    audit_markdown="Brand new re-review",
                    help_wanted=False,
                    remove_queue_label=False,
                    head_sha=head_sha,
                    prior_comment_id=500,
                    collapse_prior=True,
                    state={"bot_user_id": 555},
                )
            self.assertEqual(cid_4b, 502)
            self.assertEqual(sum(1 for m, p in p2_4b_calls if m == "POST" and p.endswith("/issues/122/comments")), 1)
            self.assertIn(("PATCH", "/repos/example-org/example-repo/issues/comments/500"), p2_4b_calls)

            # 5. Partial-publish resume (existing_pr_number=77) checks existing comments (without since=)
            #    and skips POST if comment already landed on an earlier attempt!
            resume_calls: list[tuple[str, str]] = []
            recorded_resume_cid: list[int | None] = []

            def _rest_resume_already_commented(method: str, path: str, token: str, payload: Any = None, **kwargs: Any) -> tuple[int, str]:
                resume_calls.append((method, path))
                if method == "GET" and "/issues/77/comments?" in path:
                    self.assertNotIn("since=", path)
                    return 200, json.dumps(
                        [
                            {
                                "id": 7701,
                                "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"},
                                "body": "Resumed audit body",
                            }
                        ]
                    )
                return 200, "{}"

            with (
                mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_resume_already_commented),
                mock.patch("sys.stdout", io.StringIO()),
            ):
                resumed_url = _publish_branch_and_pr(
                    cfg,
                    ds,
                    fork_token="ghp_f",
                    app_token="ghs_a",
                    rest_client=rest_client,
                    mode="resume",
                    head_sha=head_sha,
                    target_base_sha="b" * 40,
                    mirror_branch=f"mirror/pr-{head_sha[:12]}",
                    cherry_commit_sha="",
                    cherry_tree_sha="",
                    cherry_msg="",
                    pr_title="[Review] Test",
                    pr_body="Body",
                    audit_markdown="Resumed audit body",
                    help_wanted=False,
                    upstream_labels=[],
                    existing_pr_number=77,
                    existing_pr_url="https://github.com/example-org/example-repo/pull/77",
                    on_comment_posted=lambda _n, cid: recorded_resume_cid.append(cid),
                    state={"bot_user_id": 555},
                )
            self.assertEqual(resumed_url, "https://github.com/example-org/example-repo/pull/77")
            self.assertEqual(recorded_resume_cid, [7701])
            self.assertEqual(sum(1 for m, p in resume_calls if m == "POST" and p.endswith("/comments")), 0)
            self.assertEqual(sum(1 for m, p in resume_calls if m == "POST" and p.endswith("/labels")), 1)

            # 6. POST /pulls recovery on 502-after-create & 422-already-exists (and rejecting foreign fork PRs)
            for err_msg, recovered_num in (
                ("GitHub HTTP 502: Bad Gateway", 88),
                ("GitHub HTTP 422: A pull request already exists", 89),
            ):
                pr_calls: list[tuple[str, str]] = []
                created_cb: list[tuple[int, str]] = []
                mirror_br = f"mirror/pr-{recovered_num}"

                def _rest_pr_recover(
                    method: str,
                    path: str,
                    token: str,
                    payload: Any = None,
                    *,
                    _err: str = err_msg,
                    _num: int = recovered_num,
                    _br: str = mirror_br,
                    _calls: list[tuple[str, str]] = pr_calls,
                    **kwargs: Any,
                ) -> tuple[int, str]:
                    _calls.append((method, path))
                    if method == "POST" and path == "/repos/example-org/example-repo/pulls":
                        raise GitHubClientError(_err)
                    if method == "GET" and "/pulls?state=open&head=" in path:
                        return 200, json.dumps(
                            [
                                # Foreign fork PR with same branch name must be ignored
                                {
                                    "number": 999,
                                    "state": "open",
                                    "html_url": "https://github.com/example-org/example-repo/pull/999",
                                    "head": {"ref": _br, "repo": {"full_name": "attacker/example-workflow"}},
                                    "base": {"ref": "master"},
                                },
                                {
                                    "number": _num,
                                    "state": "open",
                                    "html_url": f"https://github.com/example-org/example-repo/pull/{_num}",
                                    "head": {"ref": _br, "repo": {"full_name": "example-user/example-workflow"}},
                                    "base": {"ref": "master"},
                                },
                            ]
                        )
                    if method == "POST" and path == f"/repos/example-org/example-repo/issues/{_num}/comments":
                        return 201, json.dumps({"id": _num * 10, "user": {"id": 555, "login": "auditbob[bot]", "type": "Bot"}})
                    return 200, "{}"

                with (
                    mock.patch("bitcoin_review_bot.direct_sync.run_git", return_value=mock.Mock(returncode=0, stdout="", stderr="")),
                    mock.patch("bitcoin_review_bot.direct_sync.time.sleep"),
                    mock.patch.object(GitHubClient, "_rest_request", side_effect=_rest_pr_recover),
                    mock.patch("sys.stdout", io.StringIO()),
                ):
                    out_url = _publish_branch_and_pr(
                        cfg,
                        ds,
                        fork_token="ghp_f",
                        app_token="ghs_a",
                        rest_client=rest_client,
                        mode="fast_path",
                        head_sha=head_sha,
                        target_base_sha="b" * 40,
                        mirror_branch=mirror_br,
                        cherry_commit_sha="",
                        cherry_tree_sha="",
                        cherry_msg="",
                        pr_title="[Review] Recover PR",
                        pr_body="Body",
                        audit_markdown="Recovered PR audit",
                        help_wanted=False,
                        upstream_labels=[],
                        on_pr_created=lambda n, u, _cb=created_cb: _cb.append((n, u)),
                        state={"bot_user_id": 555},
                    )
                self.assertEqual(out_url, f"https://github.com/example-org/example-repo/pull/{recovered_num}")
                self.assertEqual(created_cb, [(recovered_num, out_url)])
                self.assertEqual(sum(1 for m, p in pr_calls if m == "POST" and p.endswith("/pulls")), 1)
                self.assertEqual(
                    sum(1 for m, p in pr_calls if m == "POST" and p.endswith(f"/issues/{recovered_num}/comments")),
                    1,
                )


if __name__ == "__main__":
    unittest.main()
