"""Tests for git_sync validation, isolation, PR fallback, and corrupt clone recovery."""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker.git_sync import (
    GitCloneManager,
    GitSyncError,
    isolated_git_env,
    run_git,
    validate_repo_url,
    validate_sha,
)


def _git(cwd: Path, *args: str) -> str:
    proc = run_git(list(args), cwd=cwd, check=True)
    return proc.stdout.strip()


def _create_local_repo(root: Path) -> tuple[Path, str, str, str]:
    """Create a local upstream repo with base commit, head commit, and an unbranched PR ref."""
    upstream = root / "upstream"
    upstream.mkdir(parents=True, exist_ok=True)
    _git(upstream, "init", "-b", "main")
    _git(upstream, "config", "user.email", "test@example.com")
    _git(upstream, "config", "user.name", "Test User")

    src_dir = upstream / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "validation.cpp").write_text("int ConnectBlock() { return 1; }\n", encoding="utf-8")
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "base")
    base_sha = _git(upstream, "rev-parse", "HEAD")

    (src_dir / "validation.cpp").write_text("int ConnectBlock() { return 2; }\n", encoding="utf-8")
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "head")
    head_sha = _git(upstream, "rev-parse", "HEAD")

    # Create a detached PR commit only referenced by refs/pull/42/head.
    _git(upstream, "checkout", "--detach", base_sha)
    (src_dir / "validation.cpp").write_text("int ConnectBlock() { return 42; }\n", encoding="utf-8")
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "pr 42")
    pr_sha = _git(upstream, "rev-parse", "HEAD")
    _git(upstream, "update-ref", "refs/pull/42/head", pr_sha)
    _git(upstream, "checkout", "main")

    # Disallow arbitrary unadvertised SHA fetches so PR ref fallback is exercised.
    _git(upstream, "config", "uploadpack.allowReachableSHA1InWant", "false")
    _git(upstream, "config", "uploadpack.allowAnySHA1InWant", "false")
    _git(upstream, "config", "uploadpack.allowTipSHA1InWant", "false")

    return upstream, base_sha, head_sha, pr_sha


@contextmanager
def _sandbox_safe_file_transport(upstream: Path, pr_sha: str):
    """Allow real git operations when Windows MSYS2 sh.exe is sandbox-blocked for file://."""
    real_run_git = run_git
    bundle_dir = upstream.parent / "_bundles"
    bundle_dir.mkdir(exist_ok=True)
    main_bundle = bundle_dir / "main.bundle"
    pr_bundle = bundle_dir / "pr42.bundle"
    real_run_git(["bundle", "create", str(main_bundle), "main"], cwd=upstream)
    real_run_git(["bundle", "create", str(pr_bundle), "refs/pull/42/head"], cwd=upstream)

    def _probe_file_transport() -> bool:
        probe_dir = bundle_dir / "_probe_clone"
        proc = real_run_git(
            ["clone", "--no-checkout", "--", upstream.as_uri(), str(probe_dir)],
            cwd=bundle_dir,
            check=False,
            allow_local_repos=True,
        )
        return proc.returncode == 0

    if _probe_file_transport():
        yield
        return

    def patched_run_git(args, *, cwd, timeout_s=600.0, env=None, check=True, allow_local_repos=False):
        arg_list = list(args)
        if arg_list and arg_list[0] == "clone":
            target = Path(arg_list[-1])
            url = arg_list[-2]
            target.mkdir(parents=True, exist_ok=True)
            real_run_git(["init"], cwd=target, timeout_s=timeout_s, env=env, check=True, allow_local_repos=allow_local_repos)
            real_run_git(["remote", "add", "origin", "--", url], cwd=target, timeout_s=timeout_s, env=env, check=True, allow_local_repos=allow_local_repos)
            real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=target, timeout_s=timeout_s, env=env, check=True, allow_local_repos=allow_local_repos)
            return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")

        if arg_list and arg_list[0] == "fetch":
            ref = arg_list[-1]
            if ref == "refs/pull/42/head":
                real_run_git(["bundle", "unbundle", str(pr_bundle)], cwd=cwd, timeout_s=timeout_s, env=env, check=True, allow_local_repos=allow_local_repos)
                return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
            if ref == pr_sha:
                # Mirror uploadpack.allowReachableSHA1InWant=false so refs/pull/42/head fallback triggers.
                if check:
                    raise GitSyncError("unadvertised SHA fetch refused")
                return subprocess.CompletedProcess(["git", *arg_list], 1, "", "unadvertised SHA fetch refused")
            if ref == upstream.as_uri():
                real_run_git(["bundle", "unbundle", str(main_bundle)], cwd=cwd, timeout_s=timeout_s, env=env, check=True, allow_local_repos=allow_local_repos)
                return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
            # Arbitrary missing SHA
            if check:
                raise GitSyncError(f"couldn't find remote ref {ref}")
            return subprocess.CompletedProcess(["git", *arg_list], 128, "", "not found")

        return real_run_git(
            arg_list,
            cwd=cwd,
            timeout_s=timeout_s,
            env=env,
            check=check,
            allow_local_repos=allow_local_repos,
        )

    with mock.patch("bitcoin_audit_worker.git_sync.run_git", side_effect=patched_run_git):
        yield


class TestGitSyncValidation(unittest.TestCase):
    def test_validate_sha_strict_40_hex(self) -> None:
        valid = "A" * 40
        self.assertEqual(validate_sha(valid), "a" * 40)
        for bad in ("", "abc1234", "g" * 40, "a" * 39, "a" * 41, "1234 5678", None):
            with self.assertRaises(ValueError):
                validate_sha(bad)  # type: ignore[arg-type]

    def test_validate_repo_url_rules(self) -> None:
        self.assertEqual(
            validate_repo_url("https://github.com/bitcoin/bitcoin.git"),
            "https://github.com/bitcoin/bitcoin.git",
        )
        with self.assertRaises(ValueError):
            validate_repo_url("file:///tmp/repo")
        self.assertEqual(
            validate_repo_url("file:///tmp/repo", allow_local_repos=True),
            "file:///tmp/repo",
        )

        rejected = [
            "",
            "http://github.com/bitcoin/bitcoin.git",
            "ssh://git@github.com/bitcoin/bitcoin.git",
            "git://github.com/bitcoin/bitcoin.git",
            "/local/path/repo",
            "-oProxyCommand=evil",
            "https://github.com/bitcoin/bitcoin.git --upload-pack=evil",
            "https://github.com/bitcoin/bitcoin.git\n",
            "https://github.com/bitcoin/bitcoin\x00.git",
            "ext::sh -c touch% /tmp/pwn",
            "fd::3",
            "https://-evil.example.com/repo.git",
        ]
        for url in rejected:
            with self.assertRaises(ValueError, msg=f"Should reject {url!r}"):
                validate_repo_url(url, allow_local_repos=True)

    def test_isolated_git_env_strips_dangerous_vars(self) -> None:
        env = isolated_git_env(
            {
                "PATH": os.environ.get("PATH", ""),
                "GIT_CONFIG": "/tmp/evil",
                "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=true'",
                "GIT_DIR": "/tmp/other",
                "GIT_SSH_COMMAND": "evil",
            }
        )
        self.assertNotIn("GIT_CONFIG", env)
        self.assertNotIn("GIT_CONFIG_PARAMETERS", env)
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("GIT_SSH_COMMAND", env)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")


class TestGitCloneManager(unittest.TestCase):
    def test_sync_checkout_pr_fallback_and_corrupt_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            repo_uri = upstream.as_uri()
            clone_dir = root / "clone"
            mgr = GitCloneManager(clone_dir, allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                self.assertFalse(mgr.has_clone())
                checked = mgr.sync_and_checkout(repo_uri, base_sha, head_sha)
                self.assertEqual(checked, clone_dir)
                self.assertTrue(mgr.has_clone())
                self.assertEqual(_git(clone_dir, "rev-parse", "HEAD"), head_sha)

                # Dirty untracked file must be cleaned by checkout + clean -fdx.
                dirty_file = clone_dir / "untracked.txt"
                dirty_file.write_text("junk", encoding="utf-8")

                # Sync PR commit unreachable from main, exercising refs/pull/42/head fallback.
                mgr.sync_and_checkout(repo_uri, base_sha, pr_sha, pr_number=42)
                self.assertEqual(_git(clone_dir, "rev-parse", "HEAD"), pr_sha)
                self.assertFalse(dirty_file.exists())

                # Corrupt the clone and verify automatic recovery.
                (clone_dir / ".git" / "HEAD").write_text("corrupt-garbage", encoding="utf-8")
                mgr.sync_and_checkout(repo_uri, base_sha, head_sha)
                self.assertEqual(_git(clone_dir, "rev-parse", "HEAD"), head_sha)

    def test_sync_checkout_exact_git_cli_pr_fallback_sequence(self) -> None:
        base_sha = "a" * 40
        head_sha = "b" * 40
        repo_url = "https://github.com/bitcoin/bitcoin.git"

        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp) / "clone"
            mgr = GitCloneManager(clone_dir)
            calls: list[list[str]] = []
            pr_fetched = False

            def fake_run_git(args, *, cwd, timeout_s=600.0, env=None, check=True):
                nonlocal pr_fetched
                arg_list = list(args)
                calls.append(arg_list)
                if arg_list[:2] == ["clone", "--no-checkout"]:
                    (clone_dir / ".git").mkdir(parents=True, exist_ok=True)
                    return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
                if arg_list[:2] == ["cat-file", "-e"]:
                    if arg_list[2].startswith(head_sha) and not pr_fetched:
                        return subprocess.CompletedProcess(["git", *arg_list], 1, "", "missing")
                    return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
                if arg_list[:2] == ["fetch", "--no-tags"]:
                    if arg_list[-1] == head_sha:
                        return subprocess.CompletedProcess(["git", *arg_list], 1, "", "not advertised")
                    if arg_list[-1] == "refs/pull/99/head":
                        pr_fetched = True
                        return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")
                if arg_list == ["rev-parse", "HEAD"]:
                    return subprocess.CompletedProcess(["git", *arg_list], 0, head_sha + "\n", "")
                return subprocess.CompletedProcess(["git", *arg_list], 0, "", "")

            with mock.patch("bitcoin_audit_worker.git_sync.run_git", side_effect=fake_run_git):
                mgr.sync_and_checkout(repo_url, base_sha, head_sha, pr_number=99)

            self.assertIn(["clone", "--no-checkout", "--", repo_url, str(clone_dir)], calls)
            self.assertIn(["fetch", "--no-tags", "--", repo_url, head_sha], calls)
            self.assertIn(["fetch", "--no-tags", "--", repo_url, "refs/pull/99/head"], calls)
            self.assertIn(["checkout", "--force", "--detach", head_sha], calls)
            self.assertIn(["clean", "-fdx"], calls)

    def test_missing_commit_raises_git_sync_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, _head_sha, pr_sha = _create_local_repo(root)
            clone_dir = root / "clone"
            mgr = GitCloneManager(clone_dir, allow_local_repos=True)
            missing_sha = "f" * 40
            with _sandbox_safe_file_transport(upstream, pr_sha):
                with self.assertRaises(GitSyncError) as ctx:
                    mgr.sync_and_checkout(upstream.as_uri(), base_sha, missing_sha)
                self.assertIn("not found", str(ctx.exception))

    def test_clone_lock_serializes_threads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = GitCloneManager(Path(tmp) / "clone", allow_local_repos=True)
            events: list[str] = []
            entered_first = threading.Event()

            def worker_one() -> None:
                with mgr.clone_lock():
                    events.append("t1_enter")
                    entered_first.set()
                    time.sleep(0.15)
                    events.append("t1_exit")

            def worker_two() -> None:
                entered_first.wait(timeout=2.0)
                with mgr.clone_lock():
                    events.append("t2_enter")
                    events.append("t2_exit")

            t1 = threading.Thread(target=worker_one)
            t2 = threading.Thread(target=worker_two)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertEqual(events, ["t1_enter", "t1_exit", "t2_enter", "t2_exit"])

    def test_prepare_worktree_reuses_in_place_preserves_mtimes_and_recovers_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            repo_uri = upstream.as_uri()
            clone_dir = root / "clone"
            wt_dir = root / "wt"
            mgr = GitCloneManager(clone_dir, allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                wt = mgr.prepare_worktree(repo_uri, base_sha, head_sha, wt_dir)
                self.assertEqual(wt, wt_dir)
                self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), head_sha)

                # Record the original mtime of an untouched tracked file; after a short delay,
                # in-place reuse must leave its mtime completely unchanged (unlike worktree remove+add).
                tracked_files = [
                    p for p in wt_dir.rglob("*") if p.is_file() and ".git" not in p.parts
                ]
                self.assertTrue(tracked_files)
                sentinel_file = tracked_files[0]
                orig_mtime = sentinel_file.stat().st_mtime
                time.sleep(0.05)

                # Add untracked junk + stale index.lock inside the worktree's gitdir.
                junk = wt_dir / "leftover_untracked.tmp"
                junk.write_text("junk", encoding="utf-8")
                wt_git_dir = Path(_git(wt_dir, "rev-parse", "--git-dir"))
                if not wt_git_dir.is_absolute():
                    wt_git_dir = wt_dir / wt_git_dir
                lock_file = wt_git_dir / "index.lock"
                lock_file.write_text("stale", encoding="utf-8")

                # Second prepare_worktree at the same HEAD must reuse in-place, clean junk/lock, and keep mtime.
                mgr.prepare_worktree(repo_uri, base_sha, head_sha, wt_dir)
                self.assertFalse(junk.exists())
                self.assertFalse(lock_file.exists())
                self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), head_sha)
                self.assertEqual(sentinel_file.stat().st_mtime, orig_mtime)

                # Switching to another commit in-place updates HEAD cleanly.
                mgr.prepare_worktree(repo_uri, base_sha, base_sha, wt_dir)
                self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), base_sha)

                # Corrupting wt/.git falls back cleanly to remove+add recreation.
                wt_dot_git = wt_dir / ".git"
                os.chmod(wt_dot_git, 0o666)
                wt_dot_git.unlink()
                wt_dot_git.write_text("gitdir: /nonexistent/broken/path\n", encoding="utf-8")
                mgr.prepare_worktree(repo_uri, base_sha, head_sha, wt_dir)
                self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), head_sha)

    def test_transient_error_and_missing_commit_do_not_wipe_valid_clone(self) -> None:
        from bitcoin_audit_worker.git_sync import GitCloneBusyError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream, base_sha, head_sha, pr_sha = _create_local_repo(root)
            repo_uri = upstream.as_uri()
            clone_dir = root / "clone"
            mgr = GitCloneManager(clone_dir, allow_local_repos=True)

            with _sandbox_safe_file_transport(upstream, pr_sha):
                mgr.sync_and_checkout(repo_uri, base_sha, head_sha)
                marker = clone_dir / ".git" / "keep_me_marker"
                marker.write_text("ok", encoding="utf-8")

                # 1. Missing commit SHA must NOT delete the valid clone
                with self.assertRaises(GitSyncError):
                    mgr.sync_and_checkout(repo_uri, base_sha, "f" * 40)
                self.assertTrue(marker.exists())

                # 2. Transient network error or TimeoutExpired must NOT delete the valid clone
                for exc in (
                    GitSyncError("git fetch failed: Could not resolve host: github.com"),
                    subprocess.TimeoutExpired(["git", "fetch"], 60),
                ):
                    with mock.patch.object(mgr, "_sync_once", side_effect=exc):
                        with self.assertRaises(type(exc)):
                            mgr.sync_and_checkout(repo_uri, base_sha, head_sha)
                    self.assertTrue(marker.exists())

                # 3. clone_lock(timeout_s=...) raises GitCloneBusyError when lock is held
                held = threading.Event()
                release = threading.Event()

                def holder() -> None:
                    with mgr.clone_lock():
                        held.set()
                        release.wait(timeout=5.0)

                th = threading.Thread(target=holder, daemon=True)
                th.start()
                try:
                    self.assertTrue(held.wait(timeout=2.0))
                    with self.assertRaises(GitCloneBusyError):
                        with mgr.clone_lock(timeout_s=0.05):
                            pass
                finally:
                    release.set()
                    th.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
