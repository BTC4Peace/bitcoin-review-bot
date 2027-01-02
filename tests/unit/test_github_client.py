"""Unit tests for bitcoin_review_bot.github_client."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.github_client import (
    CrossRepositoryError,
    GitHubClient,
    GitHubClientError,
    get_pr,
    list_pending_prs,
    post_pr_comment,
    update_pr_labels,
)


class _FakeHttpResp:
    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self._raw = body.encode("utf-8")

    def read(self, limit: int = -1) -> bytes:
        return self._raw if limit < 0 else self._raw[:limit]

    def __enter__(self) -> _FakeHttpResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class GitHubClientTests(unittest.TestCase):
    def test_list_pending_prs_filters_cross_repo_missing_label_and_corrupt_metadata(self) -> None:
        payload = [
            {
                "number": 10,
                "title": "Valid same-repo PR",
                "url": "https://github.com/owner/repo/pull/10",
                "baseRefName": "review/base-1",
                "headRefName": "review/merge-1",
                "baseRefOid": "1111111",
                "headRefOid": "2222222",
                "isCrossRepository": False,
                "labels": [{"name": "needs-audit"}, {"name": "P2P"}],
            },
            {
                "number": 11,
                "title": "Cross-repo fork PR",
                "url": "https://github.com/owner/repo/pull/11",
                "baseRefName": "master",
                "headRefName": "evil",
                "baseRefOid": "1111111",
                "headRefOid": "3333333",
                "isCrossRepository": True,
                "labels": [{"name": "needs-audit"}],
            },
            {
                "number": 12,
                "title": "Missing queue label",
                "url": "https://github.com/owner/repo/pull/12",
                "baseRefName": "review/base-2",
                "headRefName": "review/merge-2",
                "baseRefOid": "1111111",
                "headRefOid": "4444444",
                "isCrossRepository": False,
                "labels": [{"name": "audited"}],
            },
            {
                "number": 13,
                "title": "Corrupt SHA",
                "url": "https://github.com/owner/repo/pull/13",
                "baseRefName": "review/base-3",
                "headRefName": "review/merge-3",
                "baseRefOid": "not-a-sha!",
                "headRefOid": "5555555",
                "isCrossRepository": False,
                "labels": [{"name": "needs-audit"}],
            },
            {
                "number": 14,
                "title": "Flag-like ref",
                "url": "https://github.com/owner/repo/pull/14",
                "baseRefName": "--upload-pack=evil",
                "headRefName": "review/merge-4",
                "baseRefOid": "1111111",
                "headRefOid": "6666666",
                "isCrossRepository": False,
                "labels": [{"name": "needs-audit"}],
            },
        ]

        stderr_buf = io.StringIO()
        proc_ok = subprocess.CompletedProcess(
            args=["gh"],
            returncode=0,
            stdout=json.dumps(payload),
            stderr="",
        )
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", return_value=proc_ok) as mock_run,
            mock.patch("sys.stderr", stderr_buf),
        ):
            prs = list_pending_prs("owner/repo", "needs-audit")

        self.assertEqual([pr.number for pr in prs], [10])
        self.assertEqual(prs[0].labels, ("needs-audit", "P2P"))
        cmd = mock_run.call_args.args[0]
        self.assertIn("--json", cmd)
        self.assertIn("isCrossRepository", cmd[cmd.index("--json") + 1])
        self.assertIn("skipping malformed PR", stderr_buf.getvalue())

    def test_get_pr_validation_and_no_comment_fetch_method(self) -> None:
        self.assertFalse(hasattr(GitHubClient, "get_comments"))
        self.assertFalse(hasattr(GitHubClient, "list_pr_comments"))

        with self.assertRaises(GitHubClientError):
            get_pr("owner/repo", 0)
        with self.assertRaises(GitHubClientError):
            get_pr("owner/repo", True)  # type: ignore[arg-type]

        raw_view = {
            "number": 55,
            "title": "Fork PR",
            "url": "https://github.com/owner/repo/pull/55",
            "baseRefName": "master",
            "headRefName": "fork-branch",
            "baseRefOid": "aaaaaaa",
            "headRefOid": "bbbbbbb",
            "isCrossRepository": True,
            "labels": [{"name": "needs-audit"}],
        }
        proc_ok = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout=json.dumps(raw_view), stderr="")
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", return_value=proc_ok),
        ):
            pr = get_pr("owner/repo", 55)
        self.assertEqual(pr.number, 55)
        self.assertTrue(pr.is_cross_repository)
        self.assertTrue(issubclass(CrossRepositoryError, GitHubClientError))

    def test_post_pr_comment_uses_stdin_retries_5xx_and_redacts_token(self) -> None:
        long_body = "Review finding\n" * 5000  # > 65 KB stdin
        calls: list[tuple[list[str], str | None]] = []
        comment_attempts = 0

        def _fake_run(cmd, **kwargs):  # noqa: ANN001
            nonlocal comment_attempts
            calls.append((list(cmd), kwargs.get("input")))
            if len(cmd) >= 2 and cmd[1] == "api":
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="[]", stderr="")
            comment_attempts += 1
            if comment_attempts == 1:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=1, stdout="", stderr="HTTP 502 Bad Gateway ghp_secret_unit_12345"
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", side_effect=_fake_run),
            mock.patch("time.sleep"),
        ):
            client = GitHubClient(owner_repo="owner/repo", retry_backoff_s=0.01)
            client.post_pr_comment(42, long_body)

        comment_calls = [c for c in calls if len(c[0]) >= 3 and c[0][1:3] == ["pr", "comment"]]
        api_calls = [c for c in calls if len(c[0]) >= 2 and c[0][1] == "api"]
        self.assertEqual(len(comment_calls), 2)
        self.assertEqual(len(api_calls), 1)
        self.assertIn("repos/owner/repo/issues/42/comments?", api_calls[0][0][2])
        self.assertEqual(comment_calls[0][0], ["gh", "pr", "comment", "42", "--repo", "owner/repo", "--body-file", "-"])
        self.assertEqual(comment_calls[0][1], long_body)

        # 401 is NOT retried and token MUST be redacted from raised error
        fail_401 = subprocess.CompletedProcess(
            args=["gh"], returncode=1, stdout="", stderr="HTTP 401 Unauthorized: token=ghp_secret_unit_12345"
        )
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", return_value=fail_401) as mock_401,
        ):
            with self.assertRaises(GitHubClientError) as ctx:
                post_pr_comment("owner/repo", 42, "body")
        self.assertEqual(mock_401.call_count, 1)
        self.assertNotIn("ghp_secret_unit_12345", str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

    def test_post_pr_comment_deduplicates_after_5xx_and_fails_closed_on_uncertain_get(self) -> None:
        self.assertFalse(hasattr(GitHubClient, "get_comments"))
        self.assertFalse(hasattr(GitHubClient, "list_pr_comments"))

        # 1. gh CLI: 502 after GitHub persisted the comment -> recovers without duplicate POST
        gh_calls: list[list[str]] = []

        def _fake_gh_already_posted(cmd, **kwargs):  # noqa: ANN001
            gh_calls.append(list(cmd))
            if len(cmd) >= 3 and cmd[1:3] == ["pr", "comment"]:
                return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="HTTP 502 Bad Gateway")
            if len(cmd) >= 2 and cmd[1] == "api":
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=json.dumps([{"id": 901, "body": "Review body\r\nline 2"}]),
                    stderr="",
                )
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", side_effect=_fake_gh_already_posted),
            mock.patch("time.sleep"),
        ):
            GitHubClient(owner_repo="owner/repo", retry_backoff_s=0.01).post_pr_comment(42, "Review body\nline 2\n")

        self.assertEqual(sum(1 for c in gh_calls if c[1:3] == ["pr", "comment"]), 1)
        self.assertEqual(sum(1 for c in gh_calls if c[1] == "api"), 1)

        # 2. gh CLI: uncertain GET (503) -> fail closed, NEVER blindly re-POST
        gh_uncertain_calls: list[list[str]] = []

        def _fake_gh_uncertain(cmd, **kwargs):  # noqa: ANN001
            gh_uncertain_calls.append(list(cmd))
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="HTTP 503 Service Unavailable")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", side_effect=_fake_gh_uncertain),
            mock.patch("time.sleep"),
        ):
            with self.assertRaises(GitHubClientError):
                GitHubClient(owner_repo="owner/repo", max_retries=3, retry_backoff_s=0.01).post_pr_comment(
                    42, "Uncertain body"
                )
        self.assertEqual(sum(1 for c in gh_uncertain_calls if c[1:3] == ["pr", "comment"]), 1)

        # 3. REST fallback: 502 after commit -> recovers via GET without duplicate POST
        rest_ops: list[tuple[str, str]] = []

        def _fake_rest_landed(self_client, method, path, token, payload=None, **kwargs):  # noqa: ANN001
            rest_ops.append((method, path))
            if method == "POST":
                raise GitHubClientError("GitHub HTTP 502: Bad Gateway")
            if method == "GET" and "/issues/42/comments?" in path:
                return 200, json.dumps([{"id": 902, "body": "REST body"}])
            raise AssertionError(f"Unexpected REST call: {method} {path}")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch.object(GitHubClient, "_rest_request", _fake_rest_landed),
            mock.patch("time.sleep"),
        ):
            GitHubClient(owner_repo="owner/repo", retry_backoff_s=0.01).post_pr_comment(42, "REST body")

        self.assertEqual(sum(1 for m, _ in rest_ops if m == "POST"), 1)
        self.assertEqual(sum(1 for m, _ in rest_ops if m == "GET"), 1)

        # 4. REST fallback: 502 before commit (GET returns []) -> retries once and succeeds
        rest_retry_ops: list[str] = []
        post_count = 0

        def _fake_rest_absent_then_ok(self_client, method, path, token, payload=None, **kwargs):  # noqa: ANN001
            nonlocal post_count
            rest_retry_ops.append(method)
            if method == "POST":
                post_count += 1
                if post_count == 1:
                    raise GitHubClientError("GitHub HTTP 502: Bad Gateway")
                return 201, json.dumps({"id": 903})
            if method == "GET":
                return 200, "[]"
            raise AssertionError(f"Unexpected method: {method}")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch.object(GitHubClient, "_rest_request", _fake_rest_absent_then_ok),
            mock.patch("time.sleep"),
        ):
            GitHubClient(owner_repo="owner/repo", retry_backoff_s=0.01).post_pr_comment(42, "REST retry body")

        self.assertEqual(rest_retry_ops, ["POST", "GET", "POST"])

        # 5. REST fallback: truncated 5 full pages (500 unrelated comments) -> fail closed, no duplicate POST
        rest_trunc_posts = 0

        def _fake_rest_truncated(self_client, method, path, token, payload=None, **kwargs):  # noqa: ANN001
            nonlocal rest_trunc_posts
            if method == "POST":
                rest_trunc_posts += 1
                raise GitHubClientError("GitHub HTTP 504: Gateway Timeout")
            if method == "GET":
                return 200, json.dumps([{"id": i + 1, "body": f"other {i}"} for i in range(100)])
            raise AssertionError(f"Unexpected method: {method}")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch.object(GitHubClient, "_rest_request", _fake_rest_truncated),
            mock.patch("time.sleep"),
        ):
            with self.assertRaises(GitHubClientError):
                GitHubClient(owner_repo="owner/repo", max_retries=3, retry_backoff_s=0.01).post_pr_comment(
                    42, "Truncated body"
                )
        self.assertEqual(rest_trunc_posts, 1)

    def test_update_pr_labels_creates_missing_labels_and_uses_repeated_flags(self) -> None:
        recorded_cmds: list[list[str]] = []

        def _fake_run(cmd, **kwargs):  # noqa: ANN001
            recorded_cmds.append(list(cmd))
            # Simulate initial `gh pr edit` failing due to missing repo label, triggering `gh label create`.
            if len(recorded_cmds) == 1 and cmd[:3] == ["gh", "pr", "edit"]:
                return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="422 label missing")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_secret_unit_12345"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
            mock.patch("subprocess.run", side_effect=_fake_run),
        ):
            update_pr_labels(
                "owner/repo",
                77,
                add=["audited", "help wanted", "audited"],
                remove=["needs-audit", "audited"],
            )

        self.assertEqual(len(recorded_cmds), 4)
        self.assertEqual(recorded_cmds[1][:4], ["gh", "label", "create", "audited"])
        self.assertIn("--force", recorded_cmds[1])
        self.assertEqual(recorded_cmds[2][:4], ["gh", "label", "create", "help wanted"])
        self.assertIn("008672", recorded_cmds[2])
        # `audited` was in both add and remove -> excluded from remove
        self.assertEqual(
            recorded_cmds[3],
            [
                "gh",
                "pr",
                "edit",
                "77",
                "--repo",
                "owner/repo",
                "--add-label",
                "audited",
                "--add-label",
                "help wanted",
                "--remove-label",
                "needs-audit",
            ],
        )

    def test_gh_env_isolation_and_rest_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            client = GitHubClient(owner_repo="owner/repo", work_dir=work_dir)
            seen_envs: list[dict[str, str]] = []
            seen_cwds: list[str] = []

            def _fake_run(cmd, **kwargs):  # noqa: ANN001
                seen_envs.append(dict(kwargs["env"]))
                seen_cwds.append(str(kwargs["cwd"]))
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="[]", stderr="")

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GH_TOKEN": "ghp_outer_only",
                        "GITHUB_TOKEN": "ghp_other",
                        "DEEPSEEK_API_KEY": "sk_leak",
                        "GEMINI_API_KEY": "gem_leak",
                    },
                    clear=False,
                ),
                mock.patch.object(GitHubClient, "_discover_gh_binary", return_value="gh"),
                mock.patch("subprocess.run", side_effect=_fake_run),
            ):
                client.list_pending_prs("needs-audit")

            self.assertEqual(seen_cwds[0], str(work_dir))
            self.assertEqual(seen_envs[0]["GH_TOKEN"], "ghp_outer_only")
            self.assertNotIn("GITHUB_TOKEN", seen_envs[0])
            self.assertNotIn("DEEPSEEK_API_KEY", seen_envs[0])
            self.assertNotIn("GEMINI_API_KEY", seen_envs[0])

        # REST fallback when gh binary is absent
        rest_pulls = [
            {
                "number": 91,
                "title": "Same repo REST",
                "html_url": "https://github.com/owner/repo/pull/91",
                "base": {"ref": "b1", "sha": "1111111", "repo": {"full_name": "owner/repo"}},
                "head": {"ref": "h1", "sha": "2222222", "repo": {"full_name": "owner/repo"}},
                "labels": [{"name": "needs-audit"}],
            },
            {
                "number": 92,
                "title": "Fork REST",
                "html_url": "https://github.com/owner/repo/pull/92",
                "base": {"ref": "master", "sha": "1111111", "repo": {"full_name": "owner/repo"}},
                "head": {"ref": "patch", "sha": "3333333", "repo": {"full_name": "attacker/repo"}},
                "labels": [{"name": "needs-audit"}],
            },
        ]

        class _FakeRestOpener:
            def open(self, req, timeout=None):  # noqa: ANN001
                self.last_url = req.full_url
                return _FakeHttpResp(200, json.dumps(rest_pulls))

        opener = _FakeRestOpener()
        with (
            mock.patch.dict(
                os.environ,
                {
                    "GH_TOKEN": "ghp_rest_tok",
                    "GITHUB_API_URL": "https://127.0.0.1:9443",
                    "SSL_CERT_FILE": "/tmp/ca.pem",
                },
                clear=False,
            ),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch("bitcoin_review_bot.github_client.ssl.create_default_context") as mock_ssl,
            mock.patch("urllib.request.build_opener", return_value=opener),
        ):
            prs = list_pending_prs("owner/repo", "needs-audit")

        self.assertEqual([p.number for p in prs], [91])
        self.assertEqual(opener.last_url, "https://127.0.0.1:9443/repos/owner/repo/pulls?state=open&per_page=100")
        mock_ssl.assert_called_once_with(cafile="/tmp/ca.pem", capath=None)

        # Reject non-HTTPS GITHUB_API_URL
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_rest_tok", "GITHUB_API_URL": "http://insecure.local"}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
        ):
            with self.assertRaises(GitHubClientError):
                list_pending_prs("owner/repo", "needs-audit")

        # 404 on REST raises GitHubClientError
        err_404 = urllib.error.HTTPError(
            "https://api.github.com/x", 404, "Not Found", Message(), io.BytesIO(b"Not Found")
        )
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_rest_tok", "GITHUB_API_URL": ""}, clear=False),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch("urllib.request.build_opener", return_value=mock.Mock(open=mock.Mock(side_effect=err_404))),
        ):
            with self.assertRaises(GitHubClientError):
                get_pr("owner/repo", 999)

    def test_rest_null_base_repo_and_leading_dash_label_and_empty_env_paths(self) -> None:
        # base.repo.full_name=None with head.repo.full_name="None" must NOT pass same-repo check
        rest_pulls = [
            {
                "number": 51,
                "title": "Malformed base repo",
                "html_url": "https://github.com/owner/repo/pull/51",
                "base": {"ref": "master", "sha": "1111111", "repo": {"full_name": None}},
                "head": {"ref": "patch", "sha": "2222222", "repo": {"full_name": "None"}},
                "labels": [{"name": "needs-audit"}],
            }
        ]

        class _FakeRestOpener:
            def open(self, req, timeout=None):  # noqa: ANN001
                return _FakeHttpResp(200, json.dumps(rest_pulls))

        with (
            mock.patch.dict(
                os.environ,
                {"GH_TOKEN": "ghp_rest_tok", "GITHUB_API_URL": "https://127.0.0.1:9443"},
                clear=False,
            ),
            mock.patch.object(GitHubClient, "_discover_gh_binary", return_value=None),
            mock.patch("urllib.request.build_opener", return_value=_FakeRestOpener()),
        ):
            prs = list_pending_prs("owner/repo", "needs-audit")
        self.assertEqual(prs, [])

        # Labels starting with '-' must be rejected so they cannot act as CLI flags
        for bad_label in ("-f", "--repo=evil", "  --bad"):
            with self.subTest(bad_label=bad_label):
                with self.assertRaises(GitHubClientError):
                    list_pending_prs("owner/repo", bad_label)
                with self.assertRaises(GitHubClientError):
                    update_pr_labels("owner/repo", 10, add=[bad_label])

        # Empty Windows env vars must not create relative Programs\GitHub CLI\gh.exe lookup
        with tempfile.TemporaryDirectory() as td:
            rel_gh = Path(td) / "Programs" / "GitHub CLI" / "gh.exe"
            rel_gh.parent.mkdir(parents=True)
            rel_gh.write_text("", encoding="utf-8")
            old_cwd = os.getcwd()
            try:
                os.chdir(td)
                with (
                    mock.patch("os.name", "nt"),
                    mock.patch("shutil.which", return_value=None),
                    mock.patch.dict(
                        os.environ,
                        {"ProgramFiles": "", "ProgramFiles(x86)": "", "LOCALAPPDATA": ""},
                        clear=False,
                    ),
                ):
                    client = GitHubClient(owner_repo="owner/repo")
                    self.assertIsNone(client._discover_gh_binary())
            finally:
                os.chdir(old_cwd)

        # BITCOIN_REVIEW_BOT_DISABLE_GH=1 forces stdlib HTTPS REST fallback even when gh is installed
        with (
            mock.patch("shutil.which", return_value="/usr/bin/gh"),
            mock.patch.dict(os.environ, {"BITCOIN_REVIEW_BOT_DISABLE_GH": "1"}, clear=False),
        ):
            self.assertIsNone(GitHubClient(owner_repo="owner/repo")._discover_gh_binary())


if __name__ == "__main__":
    unittest.main()
