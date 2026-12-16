"""Isolated git clone synchronization and strict input validation."""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import subprocess
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

logger = logging.getLogger("bitcoin_audit_worker.git_sync")

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")

_STRIPPED_GIT_ENV_KEYS = (
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_LITERAL_PATHSPECS",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH_COMMAND",
)


class GitSyncError(RuntimeError):
    """Raised when git synchronization or verification fails."""


class GitCloneBusyError(GitSyncError):
    """Raised when clone_lock cannot be acquired within the requested timeout."""


class GitCommitNotFoundError(GitSyncError):
    """Raised when a commit SHA does not exist on the remote (clone itself is healthy)."""


_CORRUPTION_ERROR_MARKERS = (
    "not a git repository",
    "corrupt",
    "bad object",
    "invalid object",
    "unable to read tree",
    "loose object",
    "packfile",
    "bad signature",
    "index file",
    "broken",
)


def validate_sha(sha: str, label: str = "sha") -> str:
    """Validate that sha is a strict 40-character hexadecimal commit hash."""
    if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
        raise ValueError(f"Invalid {label}: expected 40-hex commit SHA, got {sha!r}")
    return sha.lower()


def validate_repo_url(repo_url: str, *, allow_local_repos: bool = False) -> str:
    """Validate repository URL against strict transport and injection rules."""
    if not isinstance(repo_url, str) or not repo_url:
        raise ValueError("repo_url must be a non-empty string.")
    if any(ch.isspace() for ch in repo_url):
        raise ValueError(f"repo_url must not contain whitespace: {repo_url!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in repo_url):
        raise ValueError(f"repo_url must not contain control characters: {repo_url!r}")
    if repo_url.startswith("-"):
        raise ValueError(f"repo_url must not start with '-': {repo_url!r}")

    lowered = repo_url.lower()
    if _REMOTE_HELPER_PREFIX_RE.match(repo_url) or lowered.startswith(("ext:", "fd:")):
        raise ValueError(f"repo_url must not use git remote-helper transport: {repo_url!r}")

    if "://" not in repo_url:
        raise ValueError(f"repo_url must include an explicit URL scheme: {repo_url!r}")

    parsed = urlsplit(repo_url)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        if (
            not parsed.netloc
            or not parsed.hostname
            or parsed.netloc.startswith("-")
            or parsed.hostname.startswith("-")
        ):
            raise ValueError(f"https repo_url must include a valid host: {repo_url!r}")
        return repo_url

    if scheme == "file":
        if not allow_local_repos:
            raise ValueError("file:// repository URLs are disabled.")
        if not parsed.path:
            raise ValueError(f"file:// repo_url must include a path: {repo_url!r}")
        if parsed.netloc and parsed.netloc.startswith("-"):
            raise ValueError(f"Invalid file:// repo_url host: {repo_url!r}")
        return repo_url

    raise ValueError(f"Unsupported repo_url scheme {parsed.scheme!r}: {repo_url!r}")


def isolated_git_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a clean git environment isolated from system/global/repo-injected config."""
    env = dict(os.environ if base_env is None else base_env)
    for key in _STRIPPED_GIT_ENV_KEYS:
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float = 600.0,
    env: Mapping[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute git with fsmonitor and hooks disabled in an isolated environment."""
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        *args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=isolated_git_env(env),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise GitSyncError(f"git {' '.join(args)} failed (exit {proc.returncode}): {detail}")
    return proc


def _remove_tree(path: Path) -> None:
    """Remove a directory tree, clearing read-only attributes (e.g., Windows .git objects)."""
    if not path.exists():
        return

    def _handle_remove_readonly(func, target, _exc_info) -> None:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        func(target)

    shutil.rmtree(path, onerror=_handle_remove_readonly)


class GitCloneManager:
    """Thread-safe manager for a persistent detached git clone directory."""

    def __init__(
        self,
        clone_dir: Path | str,
        *,
        default_repo_url: str = "",
        allow_local_repos: bool = False,
        git_timeout_s: float = 600.0,
    ) -> None:
        self.clone_dir = Path(clone_dir)
        self.default_repo_url = default_repo_url
        self.allow_local_repos = allow_local_repos
        self.git_timeout_s = git_timeout_s
        self._lock = threading.RLock()

    @contextmanager
    def clone_lock(self, *, timeout_s: float | None = None) -> Iterator[None]:
        """Acquire exclusive access to clone_dir across fetch, checkout, and analysis."""
        if timeout_s is None:
            self._lock.acquire()
        else:
            acquired = self._lock.acquire(timeout=max(0.0, float(timeout_s)))
            if not acquired:
                raise GitCloneBusyError("git clone/sync already in progress")
        try:
            yield
        finally:
            self._lock.release()

    def _should_reclone_on_error(self, exc: Exception) -> bool:
        """Only wipe and re-clone /data/clone when the repo appears genuinely corrupt."""
        if isinstance(exc, (subprocess.TimeoutExpired, GitCommitNotFoundError, GitCloneBusyError)):
            return False
        if not self._is_valid_git_repo():
            return True
        low = str(exc).lower()
        return any(marker in low for marker in _CORRUPTION_ERROR_MARKERS)

    def has_clone(self) -> bool:
        """Return True if a .git directory exists inside clone_dir."""
        return (self.clone_dir / ".git").exists()

    def _is_valid_git_repo(self) -> bool:
        if not (self.clone_dir / ".git").exists():
            return False
        probe = run_git(
            ["rev-parse", "--is-inside-work-tree"],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
            return False
        obj_probe = run_git(
            ["rev-parse", "--git-dir"],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        return obj_probe.returncode == 0

    def _clean_stale_locks_in(self, git_dir: Path) -> None:
        for lock_name in ("index.lock", "HEAD.lock", "shallow.lock"):
            lock_path = git_dir / lock_name
            if lock_path.exists():
                try:
                    lock_path.unlink()
                except OSError:
                    pass

    def _clean_stale_locks(self) -> None:
        self._clean_stale_locks_in(self.clone_dir / ".git")

    def _has_commit(self, sha: str) -> bool:
        probe = run_git(
            ["cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        return probe.returncode == 0

    def _ensure_commit(
        self,
        repo_url: str,
        sha: str,
        *,
        pr_number: int | None = None,
        allow_pr_fallback: bool = False,
    ) -> None:
        if self._has_commit(sha):
            return

        fetch_sha = run_git(
            ["fetch", "--no-tags", "--", repo_url, sha],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
            check=False,
        )
        if fetch_sha.returncode == 0 and self._has_commit(sha):
            return

        if allow_pr_fallback and pr_number is not None and pr_number > 0:
            fetch_pr = run_git(
                ["fetch", "--no-tags", "--", repo_url, f"refs/pull/{pr_number}/head"],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
                check=False,
            )
            if fetch_pr.returncode == 0 and self._has_commit(sha):
                return

        # Last-resort fetch of advertised heads when direct SHA fetch is disabled.
        run_git(
            ["fetch", "--no-tags", "--", repo_url],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
            check=False,
        )
        if not self._has_commit(sha):
            raise GitCommitNotFoundError(f"Commit {sha} not found in {repo_url} after fetch.")

    def _ensure_clone_ready(self, validated_url: str) -> None:
        if self.clone_dir.exists() and not self._is_valid_git_repo():
            logger.warning(
                "Pre-existing clone at %s failed git repo validity check; removing and re-cloning.",
                self.clone_dir,
            )
            _remove_tree(self.clone_dir)

        if not (self.clone_dir / ".git").exists():
            self.clone_dir.parent.mkdir(parents=True, exist_ok=True)
            try:
                run_git(
                    ["clone", "--no-checkout", "--", validated_url, str(self.clone_dir)],
                    cwd=self.clone_dir.parent,
                    timeout_s=self.git_timeout_s,
                )
            except Exception:
                _remove_tree(self.clone_dir)
                raise
        else:
            self._clean_stale_locks()
            current_url = run_git(
                ["remote", "get-url", "origin"],
                cwd=self.clone_dir,
                timeout_s=30.0,
                check=False,
            )
            if current_url.returncode != 0:
                run_git(
                    ["remote", "add", "origin", "--", validated_url],
                    cwd=self.clone_dir,
                    timeout_s=30.0,
                )
            elif current_url.stdout.strip() != validated_url:
                run_git(
                    ["remote", "set-url", "origin", "--", validated_url],
                    cwd=self.clone_dir,
                    timeout_s=30.0,
                )

    def _sync_once(
        self,
        validated_url: str,
        validated_base: str,
        validated_head: str,
        *,
        pr_number: int | None,
    ) -> Path:
        self._ensure_clone_ready(validated_url)

        self._ensure_commit(validated_url, validated_base, allow_pr_fallback=False)
        self._ensure_commit(
            validated_url,
            validated_head,
            pr_number=pr_number,
            allow_pr_fallback=True,
        )

        run_git(
            ["checkout", "--force", "--detach", validated_head],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )
        run_git(
            ["clean", "-fdx"],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )
        head_check = run_git(
            ["rev-parse", "HEAD"],
            cwd=self.clone_dir,
            timeout_s=30.0,
        )
        if head_check.stdout.strip().lower() != validated_head:
            raise GitSyncError(
                f"Checked out HEAD {head_check.stdout.strip()} does not match {validated_head}."
            )
        return self.clone_dir

    def sync_and_checkout(
        self,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        *,
        pr_number: int | None = None,
    ) -> Path:
        """Fetch base_sha and head_sha and check out detached head_sha cleanly."""
        validated_url = validate_repo_url(repo_url, allow_local_repos=self.allow_local_repos)
        validated_base = validate_sha(base_sha, "base_sha")
        validated_head = validate_sha(head_sha, "head_sha")
        if pr_number is not None and (isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0):
            raise ValueError(f"pr_number must be a positive integer or None, got {pr_number!r}")

        with self.clone_lock():
            had_existing = self.clone_dir.exists()
            try:
                return self._sync_once(
                    validated_url,
                    validated_base,
                    validated_head,
                    pr_number=pr_number,
                )
            except (GitSyncError, subprocess.SubprocessError) as exc:
                if not had_existing or not self._should_reclone_on_error(exc):
                    raise
                # Automatic recovery from corrupt or incomplete pre-existing clone.
                logger.warning(
                    "sync_and_checkout failed with suspected clone corruption (%s); "
                    "removing %s and re-cloning.",
                    exc,
                    self.clone_dir,
                )
                _remove_tree(self.clone_dir)
                return self._sync_once(
                    validated_url,
                    validated_base,
                    validated_head,
                    pr_number=pr_number,
                )

    def _try_reuse_worktree(self, wt_path: Path, validated_head: str) -> bool:
        """Reset, clean, and checkout an existing worktree in-place to preserve unchanged file mtimes."""
        if not wt_path.exists() or not (wt_path / ".git").exists():
            return False
        inside = run_git(
            ["rev-parse", "--is-inside-work-tree"],
            cwd=wt_path,
            timeout_s=30.0,
            check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
            return False
        common = run_git(
            ["rev-parse", "--git-common-dir"],
            cwd=wt_path,
            timeout_s=30.0,
            check=False,
        )
        if common.returncode != 0 or not common.stdout.strip():
            return False
        try:
            wt_common = Path(common.stdout.strip())
            if not wt_common.is_absolute():
                wt_common = (wt_path / wt_common).resolve()
            else:
                wt_common = wt_common.resolve()
            expected_common = (self.clone_dir / ".git").resolve()
        except OSError:
            return False
        if wt_common != expected_common:
            return False

        git_dir_probe = run_git(
            ["rev-parse", "--git-dir"],
            cwd=wt_path,
            timeout_s=30.0,
            check=False,
        )
        if git_dir_probe.returncode == 0 and git_dir_probe.stdout.strip():
            wt_git_dir = Path(git_dir_probe.stdout.strip())
            if not wt_git_dir.is_absolute():
                wt_git_dir = wt_path / wt_git_dir
            self._clean_stale_locks_in(wt_git_dir)

        for args, timeout in (
            (["reset", "--hard", "--quiet"], 60.0),
            (["clean", "-ffdx"], 120.0),
        ):
            res = run_git(args, cwd=wt_path, timeout_s=timeout, check=False)
            if res.returncode != 0:
                return False

        cur_head = run_git(["rev-parse", "HEAD"], cwd=wt_path, timeout_s=30.0, check=False)
        if cur_head.returncode != 0:
            return False
        if cur_head.stdout.strip().lower() != validated_head:
            co = run_git(
                ["checkout", "--detach", validated_head],
                cwd=wt_path,
                timeout_s=self.git_timeout_s,
                check=False,
            )
            if co.returncode != 0:
                return False

        head_check = run_git(["rev-parse", "HEAD"], cwd=wt_path, timeout_s=30.0, check=False)
        if head_check.returncode != 0 or head_check.stdout.strip().lower() != validated_head:
            return False
        status_check = run_git(["status", "--porcelain"], cwd=wt_path, timeout_s=30.0, check=False)
        return status_check.returncode == 0 and not status_check.stdout.strip()

    def _prepare_worktree_once(
        self,
        validated_url: str,
        validated_base: str,
        validated_head: str,
        wt_path: Path,
        *,
        pr_number: int | None,
    ) -> None:
        self._ensure_clone_ready(validated_url)
        self._ensure_commit(validated_url, validated_base, allow_pr_fallback=False)
        self._ensure_commit(
            validated_url,
            validated_head,
            pr_number=pr_number,
            allow_pr_fallback=True,
        )

        if self._try_reuse_worktree(wt_path, validated_head):
            return

        run_git(["worktree", "prune"], cwd=self.clone_dir, timeout_s=30.0, check=False)
        if wt_path.exists():
            run_git(
                ["worktree", "remove", "--force", str(wt_path)],
                cwd=self.clone_dir,
                timeout_s=60.0,
                check=False,
            )
            _remove_tree(wt_path)
            run_git(["worktree", "prune"], cwd=self.clone_dir, timeout_s=30.0, check=False)

        wt_path.parent.mkdir(parents=True, exist_ok=True)
        run_git(
            ["worktree", "add", "--detach", "--force", str(wt_path), validated_head],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )

    def prepare_worktree(
        self,
        repo_url: str,
        base_sha: str,
        head_sha: str,
        worktree_dir: Path | str,
        *,
        pr_number: int | None = None,
    ) -> Path:
        """Prepare an isolated detached git worktree at head_sha without touching clone_dir's working tree."""
        validated_url = validate_repo_url(repo_url, allow_local_repos=self.allow_local_repos)
        validated_base = validate_sha(base_sha, "base_sha")
        validated_head = validate_sha(head_sha, "head_sha")
        if pr_number is not None and (isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0):
            raise ValueError(f"pr_number must be a positive integer or None, got {pr_number!r}")

        wt_path = Path(worktree_dir)
        with self.clone_lock():
            had_existing = self.clone_dir.exists()
            try:
                self._prepare_worktree_once(
                    validated_url,
                    validated_base,
                    validated_head,
                    wt_path,
                    pr_number=pr_number,
                )
            except (GitSyncError, subprocess.SubprocessError) as exc:
                if not had_existing or not self._should_reclone_on_error(exc):
                    raise
                logger.warning(
                    "prepare_worktree failed with suspected clone corruption (%s); "
                    "removing %s and re-cloning.",
                    exc,
                    self.clone_dir,
                )
                _remove_tree(self.clone_dir)
                self._prepare_worktree_once(
                    validated_url,
                    validated_base,
                    validated_head,
                    wt_path,
                    pr_number=pr_number,
                )

        head_check = run_git(
            ["rev-parse", "HEAD"],
            cwd=wt_path,
            timeout_s=30.0,
        )
        if head_check.stdout.strip().lower() != validated_head:
            raise GitSyncError(
                f"Worktree HEAD {head_check.stdout.strip()} does not match {validated_head}."
            )
        return wt_path

    def resolve_remote_head(self, repo_url: str, branch: str = "master") -> str:
        """Resolve the 40-hex commit SHA of refs/heads/<branch> on repo_url."""
        validated_url = validate_repo_url(repo_url, allow_local_repos=self.allow_local_repos)
        if not isinstance(branch, str) or not branch:
            raise ValueError("branch must be a non-empty string.")
        if branch.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in branch):
            raise ValueError(f"Invalid branch name: {branch!r}")

        cwd = self.clone_dir if self.clone_dir.exists() else self.clone_dir.parent
        cwd.mkdir(parents=True, exist_ok=True)
        proc = run_git(
            ["ls-remote", "--heads", "--", validated_url, f"refs/heads/{branch}"],
            cwd=cwd,
            timeout_s=min(self.git_timeout_s, 120.0),
        )
        target_ref = f"refs/heads/{branch}"
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == target_ref:
                try:
                    return validate_sha(parts[0], "remote_head")
                except ValueError as exc:
                    raise GitSyncError(str(exc)) from exc
        raise GitSyncError(f"Branch {target_ref} not found in {validated_url}.")
