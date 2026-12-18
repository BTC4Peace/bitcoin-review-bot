"""Isolated git clone synchronization and strict input validation."""

from __future__ import annotations

import inspect
import ipaddress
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

from .proc_utils import scrub_subprocess_env

logger = logging.getLogger("bitcoin_audit_worker.git_sync")

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")
_UNSAFE_PATCH_MODE_RE = re.compile(
    r"^(?:(?:new|old|deleted)\s+(?:file\s+)?mode\s+(?:120[0-7]{3}|160[0-7]{3})"
    r"|index\s+[0-9a-fA-F]+\.\.[0-9a-fA-F]+\s+(?:120[0-7]{3}|160[0-7]{3}))\s*$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_FORBIDDEN_PATCH_SEGMENTS = frozenset({".git", ".gitattributes", ".gitmodules"})
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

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
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_ALLOW_PROTOCOL",
    "GIT_PROTOCOL_FROM_USER",
)


class GitSyncError(RuntimeError):
    """Raised when git synchronization or verification fails."""

    def __init__(self, message: str, *, stderr: str = "") -> None:
        super().__init__(message)
        self.stderr = str(stderr or "")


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
    "bad signature",
)


def validate_sha(sha: str, label: str = "sha") -> str:
    """Validate that sha is a strict 40-character hexadecimal commit hash."""
    if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
        raise ValueError(f"Invalid {label}: expected 40-hex commit SHA, got {sha!r}")
    return sha.lower()


def _host_matches_allowlist(host_norm: str, allowed_hosts: Sequence[str]) -> bool:
    for entry in allowed_hosts:
        cand = str(entry or "").strip().rstrip(".").lower()
        if not cand:
            continue
        if cand.startswith("."):
            if host_norm == cand[1:] or host_norm.endswith(cand):
                return True
        elif host_norm == cand:
            return True
    return False


def validate_repo_url(
    repo_url: str,
    *,
    allow_local_repos: bool = False,
    allowed_repo_hosts: Sequence[str] | None = None,
) -> str:
    """Validate repository URL against strict transport, SSRF, and injection rules."""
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

    try:
        parsed = urlsplit(repo_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid repo_url: {repo_url!r}") from exc

    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"repo_url must not embed userinfo credentials: {repo_url!r}")

    if scheme == "https":
        if (
            not parsed.netloc
            or not hostname
            or parsed.netloc.startswith("-")
            or hostname.startswith("-")
        ):
            raise ValueError(f"https repo_url must include a valid host: {repo_url!r}")
        if port is not None and not (1 <= port <= 65535):
            raise ValueError(f"https repo_url port out of range: {repo_url!r}")

        host_norm = hostname.rstrip(".").lower()
        is_ip_literal = False
        try:
            ip_obj = ipaddress.ip_address(host_norm)
            is_ip_literal = True
        except ValueError:
            ip_obj = None

        if is_ip_literal and ip_obj is not None:
            if not allow_local_repos and (
                not ip_obj.is_global
                or ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                raise ValueError(
                    f"https repo_url must not target private, loopback, link-local, or reserved IPs: {repo_url!r}"
                )
        elif not allow_local_repos:
            if (
                host_norm == "localhost"
                or host_norm.endswith(_FORBIDDEN_HOST_SUFFIXES)
                or "." not in host_norm
            ):
                raise ValueError(f"https repo_url must not target internal host {hostname!r}")

        if allowed_repo_hosts:
            if not _host_matches_allowlist(host_norm, allowed_repo_hosts):
                raise ValueError(f"https repo_url host {hostname!r} is not in allowed_repo_hosts")
        return repo_url

    if scheme == "file":
        if not allow_local_repos:
            raise ValueError("file:// repository URLs are disabled.")
        if not parsed.path:
            raise ValueError(f"file:// repo_url must include a path: {repo_url!r}")
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            raise ValueError(f"file:// repo_url must not specify a remote host: {repo_url!r}")
        return repo_url

    raise ValueError(f"Unsupported repo_url scheme {parsed.scheme!r}: {repo_url!r}")


def _unquote_git_path(raw: str) -> str:
    """Decode a git C-quoted path (including octal UTF-8 escapes) if wrapped in double quotes."""
    text = raw.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        buf = bytearray()
        i = 0
        escapes = {
            "a": 0x07,
            "b": 0x08,
            "f": 0x0C,
            "n": 0x0A,
            "r": 0x0D,
            "t": 0x09,
            "v": 0x0B,
            "\\": ord("\\"),
            '"': ord('"'),
        }
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in "01234567" and i + 3 < len(inner) and all(c in "01234567" for c in inner[i + 1 : i + 4]):
                    buf.append(int(inner[i + 1 : i + 4], 8) & 0xFF)
                    i += 4
                    continue
                if nxt in escapes:
                    buf.append(escapes[nxt])
                    i += 2
                    continue
                buf.extend(nxt.encode("utf-8", errors="replace"))
                i += 2
                continue
            buf.extend(ch.encode("utf-8", errors="replace"))
            i += 1
        return buf.decode("utf-8", errors="replace")
    return text


def _split_diff_git_paths(rest: str) -> list[str]:
    """Extract the two path tokens from a `diff --git <a_path> <b_path>` line."""
    s = rest.strip()
    if not s:
        return []
    tokens: list[str] = []
    idx = 0
    n = len(s)
    while idx < n and len(tokens) < 2:
        while idx < n and s[idx] == " ":
            idx += 1
        if idx >= n:
            break
        if s[idx] == '"':
            end = idx + 1
            while end < n:
                if s[end] == "\\" and end + 1 < n:
                    end += 2
                    continue
                if s[end] == '"':
                    end += 1
                    break
                end += 1
            tokens.append(s[idx:end])
            idx = end
        else:
            if len(tokens) == 0:
                # Look for ` b/` boundary in unquoted `a/... b/...` headers
                split_pos = s.find(" b/", idx)
                if split_pos != -1:
                    tokens.append(s[idx:split_pos])
                    idx = split_pos + 1
                    continue
            end = s.find(" ", idx)
            if end == -1:
                tokens.append(s[idx:])
                idx = n
            else:
                tokens.append(s[idx:end])
                idx = end + 1
    if len(tokens) == 1 and idx < n:
        rem = s[idx:].strip()
        if rem:
            tokens.append(rem)
    return tokens


def _validate_patch_path(raw_path: str, *, strip_ab_prefix: bool = True) -> None:
    """Reject unsafe patch paths (traversal, absolute paths, .git/.gitattributes/.gitmodules)."""
    # Strip trailing timestamp tab on `--- path\t2026-...` headers when unquoted
    candidate = raw_path.strip()
    if not candidate.startswith('"') and "\t" in candidate:
        candidate = candidate.split("\t", 1)[0]
    unquoted = _unquote_git_path(candidate)
    if not unquoted or unquoted == "/dev/null":
        return
    if "\x00" in unquoted:
        raise ValueError("Patch path contains NUL byte.")
    if strip_ab_prefix and (unquoted.startswith("a/") or unquoted.startswith("b/")):
        unquoted = unquoted[2:]
    if not unquoted:
        raise ValueError("Patch path is empty after prefix stripping.")
    if unquoted.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(unquoted):
        raise ValueError(f"Patch path must be relative: {unquoted!r}")
    for seg in re.split(r"[/\\]+", unquoted):
        if not seg:
            continue
        cleaned = seg.rstrip(" .").lower()
        if seg == ".." or cleaned in _FORBIDDEN_PATCH_SEGMENTS:
            raise ValueError(f"Patch touches forbidden path component {seg!r}: {unquoted!r}")


def reject_unsafe_patch_text(patch_text: str) -> None:
    """Validate unified diff text before `git apply`, rejecting symlinks, submodules, and git metadata edits."""
    if not isinstance(patch_text, str):
        raise ValueError("patch_text must be a string.")
    if "\x00" in patch_text:
        raise ValueError("patch_text must not contain NUL bytes.")
    if not patch_text.strip():
        return

    for raw_line in patch_text.splitlines():
        line = raw_line.rstrip("\r")
        if _UNSAFE_PATCH_MODE_RE.match(line):
            raise ValueError(f"Patch uses forbidden symlink/submodule mode: {line.strip()!r}")
        if line.startswith("diff --git "):
            for tok in _split_diff_git_paths(line[len("diff --git ") :]):
                _validate_patch_path(tok, strip_ab_prefix=True)
        elif line.startswith("--- ") or line.startswith("+++ "):
            _validate_patch_path(line[4:], strip_ab_prefix=True)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            path_part = line.split(" ", 2)[2]
            _validate_patch_path(path_part, strip_ab_prefix=False)
        elif line.startswith("Binary files ") and line.endswith(" differ"):
            middle = line[len("Binary files ") : -len(" differ")]
            if " and " in middle:
                left, right = middle.split(" and ", 1)
                _validate_patch_path(left, strip_ab_prefix=True)
                _validate_patch_path(right, strip_ab_prefix=True)


def apply_patch_index(
    repo_path: Path,
    patch_text: str,
    *,
    timeout_s: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    """Validate and apply a unified diff into repo_path's index & working tree with symlinks disabled."""
    reject_unsafe_patch_text(patch_text)
    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.symlinks=false",
            "apply",
            "--index",
            "--whitespace=nowarn",
            "-",
        ],
        cwd=str(repo_path),
        input=patch_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=isolated_git_env(),
        timeout=timeout_s,
        check=False,
    )
    return proc


def isolated_git_env(
    base_env: Mapping[str, str] | None = None,
    *,
    allow_local_repos: bool = False,
) -> dict[str, str]:
    """Return a scrubbed git environment isolated from system/global/repo-injected config and secrets."""
    env = scrub_subprocess_env(base_env)
    for key in _STRIPPED_GIT_ENV_KEYS:
        env.pop(key, None)
    for key in list(env.keys()):
        if key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = "https:file" if allow_local_repos else "https"
    return env


def run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float = 600.0,
    env: Mapping[str, str] | None = None,
    check: bool = True,
    allow_local_repos: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute git with fsmonitor, hooks, symlinks, redirects, and submodules hardened."""
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "submodule.recurse=false",
    ]
    if allow_local_repos:
        cmd.extend(["-c", "protocol.file.allow=always"])
    cmd.extend(args)

    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=isolated_git_env(env, allow_local_repos=allow_local_repos),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    if check and proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        detail = stderr or (proc.stdout or "").strip()
        raise GitSyncError(
            f"git {' '.join(args)} failed (exit {proc.returncode}): {detail}",
            stderr=stderr,
        )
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
        allowed_repo_hosts: Sequence[str] | None = None,
        git_timeout_s: float = 600.0,
    ) -> None:
        self.clone_dir = Path(clone_dir)
        self.default_repo_url = default_repo_url
        self.allow_local_repos = allow_local_repos
        self.allowed_repo_hosts: tuple[str, ...] | None = (
            tuple(str(h).strip() for h in allowed_repo_hosts if str(h).strip())
            if allowed_repo_hosts is not None
            else None
        )
        self.git_timeout_s = git_timeout_s
        self._lock = threading.RLock()

    def _run_git(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout_s: float | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        allow_local_repos: bool | None = None,
    ) -> subprocess.CompletedProcess[str]:
        eff_timeout = self.git_timeout_s if timeout_s is None else timeout_s
        eff_local = self.allow_local_repos if allow_local_repos is None else bool(allow_local_repos)
        if eff_local:
            try:
                sig = inspect.signature(run_git)
                params = sig.parameters
                if "allow_local_repos" in params or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                ):
                    return run_git(
                        args,
                        cwd=cwd,
                        timeout_s=eff_timeout,
                        env=env,
                        check=check,
                        allow_local_repos=True,
                    )
            except (TypeError, ValueError):
                pass
        return run_git(
            args,
            cwd=cwd,
            timeout_s=eff_timeout,
            env=env,
            check=check,
        )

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

    def _has_active_worktrees(self) -> bool:
        """Return True if any linked worktree registered under clone_dir/.git/worktrees still exists."""
        wt_admin_root = self.clone_dir / ".git" / "worktrees"
        if not wt_admin_root.is_dir():
            return False
        try:
            entries = list(wt_admin_root.iterdir())
        except OSError:
            return True
        for entry in entries:
            if not entry.is_dir():
                continue
            gitdir_file = entry / "gitdir"
            if not gitdir_file.is_file():
                continue
            try:
                target = Path(gitdir_file.read_text(encoding="utf-8", errors="replace").strip())
                if target.exists() or target.parent.exists():
                    return True
            except OSError:
                return True
        return False

    def _should_reclone_on_error(self, exc: Exception) -> bool:
        """Only wipe and re-clone /data/clone when the repo appears genuinely corrupt and has no active worktrees."""
        if isinstance(exc, (subprocess.TimeoutExpired, GitCommitNotFoundError, GitCloneBusyError)):
            return False
        if self._has_active_worktrees():
            logger.warning(
                "Refusing to wipe %s because active linked worktrees exist under .git/worktrees/.",
                self.clone_dir,
            )
            return False
        if not self._is_valid_git_repo():
            return True
        if isinstance(exc, GitSyncError):
            err_text = exc.stderr
        elif isinstance(exc, subprocess.CalledProcessError):
            err_text = str(exc.stderr or "")
        else:
            err_text = ""
        low = err_text.lower()
        return any(marker in low for marker in _CORRUPTION_ERROR_MARKERS)

    def has_clone(self) -> bool:
        """Return True if a .git directory exists inside clone_dir."""
        return (self.clone_dir / ".git").exists()

    def _is_valid_git_repo(self) -> bool:
        if not (self.clone_dir / ".git").exists():
            return False
        probe = self._run_git(
            ["rev-parse", "--is-inside-work-tree"],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
            return False
        obj_probe = self._run_git(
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
        probe = self._run_git(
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

        fetch_sha = self._run_git(
            ["fetch", "--no-tags", "--", repo_url, sha],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
            check=False,
        )
        if fetch_sha.returncode == 0 and self._has_commit(sha):
            return

        if allow_pr_fallback and pr_number is not None and pr_number > 0:
            fetch_pr = self._run_git(
                ["fetch", "--no-tags", "--", repo_url, f"refs/pull/{pr_number}/head"],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
                check=False,
            )
            if fetch_pr.returncode == 0 and self._has_commit(sha):
                return

        # Last-resort fetch of advertised heads when direct SHA fetch is disabled.
        self._run_git(
            ["fetch", "--no-tags", "--", repo_url],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
            check=False,
        )
        if not self._has_commit(sha):
            raise GitCommitNotFoundError(f"Commit {sha} not found in {repo_url} after fetch.")

    def _ensure_clone_ready(self, validated_url: str) -> None:
        if self.clone_dir.exists() and not self._is_valid_git_repo():
            if self._has_active_worktrees():
                raise GitSyncError(
                    f"Pre-existing clone at {self.clone_dir} failed validity check while active worktrees exist."
                )
            logger.warning(
                "Pre-existing clone at %s failed git repo validity check; removing and re-cloning.",
                self.clone_dir,
            )
            _remove_tree(self.clone_dir)

        if not (self.clone_dir / ".git").exists():
            self.clone_dir.parent.mkdir(parents=True, exist_ok=True)
            try:
                self._run_git(
                    ["clone", "--no-checkout", "--", validated_url, str(self.clone_dir)],
                    cwd=self.clone_dir.parent,
                    timeout_s=self.git_timeout_s,
                )
            except Exception:
                _remove_tree(self.clone_dir)
                raise
        else:
            self._clean_stale_locks()
            current_url = self._run_git(
                ["remote", "get-url", "origin"],
                cwd=self.clone_dir,
                timeout_s=30.0,
                check=False,
            )
            if current_url.returncode != 0:
                origin_target = self.default_repo_url or validated_url
                self._run_git(
                    ["remote", "add", "origin", "--", origin_target],
                    cwd=self.clone_dir,
                    timeout_s=30.0,
                )
            elif (
                self.default_repo_url
                and validated_url == self.default_repo_url
                and current_url.stdout.strip() != validated_url
            ):
                self._run_git(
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

        self._run_git(
            ["checkout", "--force", "--detach", validated_head],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )
        self._run_git(
            ["clean", "-fdx"],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )
        head_check = self._run_git(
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
        validated_url = validate_repo_url(
            repo_url,
            allow_local_repos=self.allow_local_repos,
            allowed_repo_hosts=self.allowed_repo_hosts,
        )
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
        inside = self._run_git(
            ["rev-parse", "--is-inside-work-tree"],
            cwd=wt_path,
            timeout_s=30.0,
            check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
            return False
        common = self._run_git(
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

        git_dir_probe = self._run_git(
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
            res = self._run_git(args, cwd=wt_path, timeout_s=timeout, check=False)
            if res.returncode != 0:
                return False

        cur_head = self._run_git(["rev-parse", "HEAD"], cwd=wt_path, timeout_s=30.0, check=False)
        if cur_head.returncode != 0:
            return False
        if cur_head.stdout.strip().lower() != validated_head:
            co = self._run_git(
                ["checkout", "--detach", validated_head],
                cwd=wt_path,
                timeout_s=self.git_timeout_s,
                check=False,
            )
            if co.returncode != 0:
                return False

        head_check = self._run_git(["rev-parse", "HEAD"], cwd=wt_path, timeout_s=30.0, check=False)
        if head_check.returncode != 0 or head_check.stdout.strip().lower() != validated_head:
            return False
        status_check = self._run_git(["status", "--porcelain"], cwd=wt_path, timeout_s=30.0, check=False)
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

        self._run_git(["worktree", "prune"], cwd=self.clone_dir, timeout_s=30.0, check=False)
        if wt_path.exists():
            self._run_git(
                ["worktree", "remove", "--force", str(wt_path)],
                cwd=self.clone_dir,
                timeout_s=60.0,
                check=False,
            )
            _remove_tree(wt_path)
            self._run_git(["worktree", "prune"], cwd=self.clone_dir, timeout_s=30.0, check=False)

        wt_path.parent.mkdir(parents=True, exist_ok=True)
        self._run_git(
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
        validated_url = validate_repo_url(
            repo_url,
            allow_local_repos=self.allow_local_repos,
            allowed_repo_hosts=self.allowed_repo_hosts,
        )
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

            head_check = self._run_git(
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
        validated_url = validate_repo_url(
            repo_url,
            allow_local_repos=self.allow_local_repos,
            allowed_repo_hosts=self.allowed_repo_hosts,
        )
        if not isinstance(branch, str) or not branch:
            raise ValueError("branch must be a non-empty string.")
        if branch.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in branch):
            raise ValueError(f"Invalid branch name: {branch!r}")

        cwd = self.clone_dir.parent
        cwd.mkdir(parents=True, exist_ok=True)
        proc = self._run_git(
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
