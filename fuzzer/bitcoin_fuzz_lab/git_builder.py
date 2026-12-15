"""Isolated git repository management and multi-configuration CMake builder."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import (
    FuzzerConfig,
    validate_branch_name,
    validate_repo_url,
    validate_sha,
    validate_target_name,
)
from bitcoin_fuzz_lab.process_guard import (
    SubprocessResult,
    clean_fuzz_env,
    run_guarded_subprocess,
)
from bitcoin_fuzz_lab.telemetry import format_snapshot_inline

logger = logging.getLogger("bitcoin_fuzz_lab.git_builder")

STAMP_FILENAME = ".fuzz_lab_stamp.json"

EPHYRA_STATIC_TARGETS: tuple[str, ...] = (
    "bitcoin_node",
    "bitcoin_common",
    "bitcoin_consensus",
    "bitcoin_crypto",
    "bitcoin_util",
    "bitcoin_clientversion",
    "test_util",
    "minisketch",
    "secp256k1",
    "leveldb",
    "crc32c",
    "univalue",
)

BUILD_PRESETS: tuple[str, ...] = (
    "build_ephyra_cov",
    "build_ephyra_san",
    "build_fuzz_nosan",
    "build_fuzz_san",
    "build_afl",
    "build_afl_cmplog",
    "build_hfuzz",
    "build_valgrind",
)


class GitSyncError(RuntimeError):
    """Raised when git synchronization, ref resolution, or worktree setup fails."""


class BuildError(RuntimeError):
    """Raised when a CMake/Ninja build configuration fails."""


@dataclass(frozen=True, slots=True)
class BuildResult:
    """Outcome of building or verifying a single CMake preset."""

    preset: str
    build_dir: Path
    ok: bool
    skipped: bool = False
    preempted: bool = False
    tree_hash: str = ""
    commit_sha: str = ""
    elapsed_s: float = 0.0
    skipped_reason: str = ""
    error: str = ""


def resolve_binary(base_path: Path) -> Path:
    """Resolve an executable path, accounting for .exe suffix on Windows."""
    if base_path.exists():
        return base_path
    if os.name == "nt":
        exe_path = base_path.with_suffix(".exe")
        if exe_path.exists():
            return exe_path
    return base_path


def _remove_tree(path: Path) -> None:
    """Remove a directory tree, clearing read-only attributes on Windows."""
    if not path.exists():
        return

    def _handle_remove_readonly(func: Any, target: str, _exc_info: Any) -> None:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        func(target)

    shutil.rmtree(path, onerror=_handle_remove_readonly)


def run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_s: float = 600.0,
    env: Mapping[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute git with fsmonitor and hooks disabled in a sanitized environment."""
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
        env=clean_fuzz_env(env),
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


def _validate_positive_pr(ref: str) -> int:
    text = (ref or "").strip().lstrip("#")
    if not text.isdigit():
        raise ValueError(f"Invalid PR number: {ref!r}")
    pr_num = int(text)
    if pr_num <= 0:
        raise ValueError(f"PR number must be positive, got {ref!r}")
    return pr_num


class GitRepoManager:
    """Thread-safe manager for target/upstream clone, detached worktrees, and qa-assets."""

    def __init__(
        self,
        config: FuzzerConfig,
        *,
        git_timeout_s: float = 600.0,
    ) -> None:
        self.config = config
        self.clone_dir = Path(config.clone_dir)
        self.worktrees_dir = Path(config.worktrees_dir)
        self.qa_assets_dir = Path(config.qa_assets_dir)
        self.allow_local_repos = bool(config.allow_local_repos)
        self.git_timeout_s = float(git_timeout_s)
        self._lock = threading.RLock()
        self._qa_lock = threading.Lock()

    def _is_valid_git_repo(self, repo_dir: Path) -> bool:
        if not (repo_dir / ".git").exists():
            return False
        probe = run_git(
            ["rev-parse", "--is-inside-work-tree"],
            cwd=repo_dir,
            timeout_s=30.0,
            check=False,
        )
        if probe.returncode != 0 or probe.stdout.strip().lower() != "true":
            return False
        git_dir_probe = run_git(
            ["rev-parse", "--git-dir"],
            cwd=repo_dir,
            timeout_s=30.0,
            check=False,
        )
        return git_dir_probe.returncode == 0

    def _clean_stale_locks(self, repo_dir: Path) -> None:
        git_dir = repo_dir / ".git"
        if not git_dir.is_dir():
            return
        for lock_name in ("index.lock", "HEAD.lock", "shallow.lock", "packed-refs.lock"):
            lock_path = git_dir / lock_name
            if lock_path.exists():
                try:
                    lock_path.unlink()
                except OSError:
                    pass
        wt_meta_dir = git_dir / "worktrees"
        if wt_meta_dir.is_dir():
            for entry in wt_meta_dir.iterdir():
                if entry.is_dir():
                    for lock_name in ("index.lock", "HEAD.lock"):
                        lp = entry / lock_name
                        if lp.exists():
                            try:
                                lp.unlink()
                            except OSError:
                                pass

    def _has_commit(self, sha: str) -> bool:
        probe = run_git(
            ["cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        return probe.returncode == 0

    def _ensure_remote(self, name: str, validated_url: str) -> None:
        current = run_git(
            ["remote", "get-url", name],
            cwd=self.clone_dir,
            timeout_s=30.0,
            check=False,
        )
        if current.returncode != 0:
            run_git(
                ["remote", "add", name, "--", validated_url],
                cwd=self.clone_dir,
                timeout_s=30.0,
            )
        elif current.stdout.strip() != validated_url:
            run_git(
                ["remote", "set-url", name, "--", validated_url],
                cwd=self.clone_dir,
                timeout_s=30.0,
            )

    def _ensure_clone_ready(self, target_url: str, upstream_url: str) -> None:
        if self.clone_dir.exists() and not self._is_valid_git_repo(self.clone_dir):
            _remove_tree(self.clone_dir)

        if not (self.clone_dir / ".git").exists():
            self.clone_dir.parent.mkdir(parents=True, exist_ok=True)
            try:
                run_git(
                    ["clone", "--no-checkout", "--", target_url, str(self.clone_dir)],
                    cwd=self.clone_dir.parent,
                    timeout_s=self.git_timeout_s,
                )
            except Exception:
                _remove_tree(self.clone_dir)
                raise
        else:
            self._clean_stale_locks(self.clone_dir)
            self._ensure_remote("origin", target_url)

        if upstream_url:
            self._ensure_remote("upstream", upstream_url)

    def _sync_once(
        self,
        target_url: str,
        upstream_url: str,
        *,
        ref_type: str,
        ref: str,
    ) -> str:
        self._ensure_clone_ready(target_url, upstream_url)

        # Fetch origin and optional upstream (upstream failure is logged, not fatal for fork targets).
        run_git(
            ["fetch", "--no-tags", "--prune", "origin"],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )
        if upstream_url:
            up_proc = run_git(
                ["fetch", "--no-tags", "--prune", "upstream"],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
                check=False,
            )
            if up_proc.returncode != 0:
                logger.warning("Upstream fetch warning: %s", (up_proc.stderr or "").strip())

        if ref_type == "sha":
            sha = validate_sha(ref, "target_sha")
            if not self._has_commit(sha):
                run_git(
                    ["fetch", "--no-tags", "--", target_url, sha],
                    cwd=self.clone_dir,
                    timeout_s=self.git_timeout_s,
                    check=False,
                )
            if not self._has_commit(sha):
                raise GitSyncError(f"Commit {sha} not found in {target_url}")
            return sha

        if ref_type == "pr":
            pr_num = _validate_positive_pr(ref)
            pr_ref = f"refs/pull/{pr_num}/head"
            run_git(
                ["fetch", "--no-tags", "--", target_url, pr_ref],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
            )
            head_proc = run_git(
                ["rev-parse", "FETCH_HEAD"],
                cwd=self.clone_dir,
                timeout_s=30.0,
            )
            return validate_sha(head_proc.stdout.strip(), "pr_head_sha")

        if ref_type == "branch":
            branch = validate_branch_name(ref or self.config.target_branch)
            run_git(
                ["fetch", "--no-tags", "--", target_url, f"refs/heads/{branch}"],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
            )
            head_proc = run_git(
                ["rev-parse", "FETCH_HEAD"],
                cwd=self.clone_dir,
                timeout_s=30.0,
            )
            return validate_sha(head_proc.stdout.strip(), "branch_head_sha")

        raise ValueError(f"Unsupported ref_type: {ref_type!r}")

    def sync_repos(self, *, ref_type: str = "branch", ref: str = "") -> str:
        """Synchronize origin/upstream into clone_dir and resolve target commit SHA."""
        target_url = validate_repo_url(
            self.config.target_repo_url,
            allow_local_repos=self.allow_local_repos,
        )
        upstream_url = (
            validate_repo_url(
                self.config.upstream_repo_url,
                allow_local_repos=self.allow_local_repos,
            )
            if self.config.upstream_repo_url.strip()
            else ""
        )
        with self._lock:
            had_existing = self.clone_dir.exists()
            try:
                return self._sync_once(
                    target_url,
                    upstream_url,
                    ref_type=ref_type,
                    ref=ref,
                )
            except (GitSyncError, subprocess.SubprocessError):
                if not had_existing:
                    raise
                logger.warning("Recovering corrupt clone at %s", self.clone_dir)
                _remove_tree(self.clone_dir)
                return self._sync_once(
                    target_url,
                    upstream_url,
                    ref_type=ref_type,
                    ref=ref,
                )

    def resolve_ref(self, *, ref_type: str, ref: str) -> str:
        """Resolve a PR number, branch name, or 40-hex SHA to a verified commit SHA."""
        return self.sync_repos(ref_type=ref_type, ref=ref)

    def _prepare_worktree_once(self, wt_path: Path, commit_sha: str) -> None:
        target_url = validate_repo_url(
            self.config.target_repo_url,
            allow_local_repos=self.allow_local_repos,
        )
        upstream_url = (
            validate_repo_url(
                self.config.upstream_repo_url,
                allow_local_repos=self.allow_local_repos,
            )
            if self.config.upstream_repo_url.strip()
            else ""
        )
        self._ensure_clone_ready(target_url, upstream_url)
        if not self._has_commit(commit_sha):
            run_git(
                ["fetch", "--no-tags", "--", target_url, commit_sha],
                cwd=self.clone_dir,
                timeout_s=self.git_timeout_s,
                check=False,
            )
        if not self._has_commit(commit_sha):
            raise GitSyncError(f"Commit {commit_sha} not available in {self.clone_dir}")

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
            ["worktree", "add", "--detach", "--force", str(wt_path), commit_sha],
            cwd=self.clone_dir,
            timeout_s=self.git_timeout_s,
        )

    def prepare_worktree(self, name: str, commit_sha: str) -> Path:
        """Create an isolated detached worktree at /data/worktrees/<name> for commit_sha."""
        safe_name = validate_target_name(name)
        validated_sha = validate_sha(commit_sha, "commit_sha")
        wt_path = self.worktrees_dir / safe_name

        with self._lock:
            had_existing = self.clone_dir.exists()
            try:
                self._prepare_worktree_once(wt_path, validated_sha)
            except (GitSyncError, subprocess.SubprocessError):
                if not had_existing:
                    raise
                _remove_tree(self.clone_dir)
                self._prepare_worktree_once(wt_path, validated_sha)

        head_check = run_git(["rev-parse", "HEAD"], cwd=wt_path, timeout_s=30.0)
        if head_check.stdout.strip().lower() != validated_sha:
            raise GitSyncError(
                f"Worktree HEAD {head_check.stdout.strip()} does not match {validated_sha}"
            )
        return wt_path

    def sync_qa_assets(self) -> Path:
        """Shallow-clone or update qa-assets (fuzz_corpora/ and fuzz_dicts/) into qa_assets_dir."""
        qa_url = validate_repo_url(
            self.config.qa_assets_url,
            allow_local_repos=self.allow_local_repos,
        )
        qa_timeout_s = max(float(self.git_timeout_s), 1800.0)
        with self._qa_lock:
            if self.qa_assets_dir.exists() and not self._is_valid_git_repo(self.qa_assets_dir):
                _remove_tree(self.qa_assets_dir)

            if not (self.qa_assets_dir / ".git").exists():
                self.qa_assets_dir.parent.mkdir(parents=True, exist_ok=True)
                try:
                    # Single shallow packfile clone without --filter=blob:none: fuzz_corpora +
                    # fuzz_dicts represent almost the entire qa-assets repo, so lazy promisor
                    # fetches only add extra round-trips and slow down sparse-checkout set.
                    run_git(
                        [
                            "clone",
                            "--depth=1",
                            "--no-checkout",
                            "--sparse",
                            "--",
                            qa_url,
                            str(self.qa_assets_dir),
                        ],
                        cwd=self.qa_assets_dir.parent,
                        timeout_s=qa_timeout_s,
                    )
                    run_git(
                        ["sparse-checkout", "init", "--cone"],
                        cwd=self.qa_assets_dir,
                        timeout_s=120.0,
                    )
                    run_git(
                        ["sparse-checkout", "set", "fuzz_corpora", "fuzz_dicts"],
                        cwd=self.qa_assets_dir,
                        timeout_s=qa_timeout_s,
                    )
                    run_git(
                        ["checkout", "--force", "HEAD"],
                        cwd=self.qa_assets_dir,
                        timeout_s=qa_timeout_s,
                    )
                except Exception:
                    _remove_tree(self.qa_assets_dir)
                    raise
            else:
                self._clean_stale_locks(self.qa_assets_dir)
                run_git(
                    ["fetch", "--depth=1", "--no-tags", "origin"],
                    cwd=self.qa_assets_dir,
                    timeout_s=qa_timeout_s,
                )
                run_git(
                    ["sparse-checkout", "set", "fuzz_corpora", "fuzz_dicts"],
                    cwd=self.qa_assets_dir,
                    timeout_s=qa_timeout_s,
                    check=False,
                )
                run_git(
                    ["checkout", "--force", "FETCH_HEAD"],
                    cwd=self.qa_assets_dir,
                    timeout_s=qa_timeout_s,
                )
        return self.qa_assets_dir

    def compute_cpp_tree_hash(self, worktree_dir: Path) -> str:
        """Compute deterministic SHA-256 of C++/CMake tree (excluding doc/ and test/functional/)."""
        proc = run_git(
            ["ls-tree", "-r", "HEAD", "--", "src/", "CMakeLists.txt", "cmake/"],
            cwd=worktree_dir,
            timeout_s=60.0,
            check=False,
        )
        entries: list[str] = []
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if not line.strip():
                    continue
                if "\t" not in line:
                    continue
                meta, rel_path = line.split("\t", 1)
                norm = rel_path.replace("\\", "/").lstrip("./")
                if norm.startswith(("doc/", "test/functional/", "src/doc/")):
                    continue
                parts = meta.split()
                oid = parts[2] if len(parts) >= 3 else meta
                entries.append(f"{oid}\t{norm}")
        entries.sort()
        digest = hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest()
        return digest


class BuildManager:
    """Builds and stamps all 7 fuzz/ephyra/valgrind CMake configurations (plus CMPLOG)."""

    def __init__(self, config: FuzzerConfig) -> None:
        self.config = config
        self.data_dir = Path(config.data_dir)
        self.ccache_dir = Path(config.ccache_dir)

    def build_dir_for(self, preset: str) -> Path:
        if preset not in BUILD_PRESETS:
            raise ValueError(f"Unknown build preset: {preset!r}")
        return self.data_dir / preset

    def _stamp_path(self, build_dir: Path) -> Path:
        return build_dir / STAMP_FILENAME

    def _read_stamp(self, build_dir: Path) -> dict[str, str]:
        sp = self._stamp_path(build_dir)
        if not sp.is_file():
            return {}
        try:
            data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): str(v) for k, v in data.items()}

    def _write_stamp(
        self,
        build_dir: Path,
        *,
        preset: str,
        tree_hash: str,
        commit_sha: str,
    ) -> None:
        payload = {
            "preset": preset,
            "tree_hash": tree_hash,
            "commit_sha": commit_sha,
        }
        tmp = build_dir / f"{STAMP_FILENAME}.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self._stamp_path(build_dir))

    def _preset_outputs_exist(self, preset: str, build_dir: Path) -> bool:
        if preset in ("build_ephyra_cov", "build_ephyra_san"):
            # Require at least core static libraries or any .a archive produced in lib/ or src/
            candidates = (
                build_dir / "lib" / "libbitcoin_node.a",
                build_dir / "src" / "libbitcoin_node.a",
                build_dir / "lib" / "libbitcoin_consensus.a",
                build_dir / "src" / "libbitcoin_consensus.a",
            )
            if any(c.is_file() for c in candidates):
                return True
            return any(build_dir.glob("**/*.a"))
        fuzz_bin = resolve_binary(build_dir / "bin" / "fuzz")
        return fuzz_bin.is_file()

    def is_up_to_date(self, preset: str, tree_hash: str) -> bool:
        if not tree_hash:
            return False
        build_dir = self.build_dir_for(preset)
        stamp = self._read_stamp(build_dir)
        if stamp.get("preset") != preset or stamp.get("tree_hash") != tree_hash:
            return False
        return self._preset_outputs_exist(preset, build_dir)

    def _base_cmake_configure_cmd(self, worktree_dir: Path, build_dir: Path) -> list[str]:
        return [
            "cmake",
            "-S",
            str(worktree_dir),
            "-B",
            str(build_dir),
            "-G",
            "Ninja",
            "-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld",
            "-DCMAKE_SHARED_LINKER_FLAGS=-fuse-ld=lld",
            "-DCMAKE_C_COMPILER_LAUNCHER=ccache",
            "-DCMAKE_CXX_COMPILER_LAUNCHER=ccache",
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
            "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O1 -g -fno-omit-frame-pointer",
            f"-DCMAKE_JOB_POOLS=compile={self.config.build_jobs};link={self.config.link_jobs}",
            "-DCMAKE_JOB_POOL_COMPILE=compile",
            "-DCMAKE_JOB_POOL_LINK=link",
        ]

    def _build_env(self, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:
        merged: dict[str, str] = {
            "CCACHE_DIR": str(self.ccache_dir),
            "CCACHE_MAXSIZE": f"{self.config.ccache_max_gb}G",
        }
        if extra_env:
            merged.update(extra_env)
        return clean_fuzz_env(extra_env=merged)

    def _run_guarded_build(
        self,
        cmd: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        preempt_event: threading.Event | None,
        stop_event: threading.Event | None,
    ) -> SubprocessResult:
        return run_guarded_subprocess(
            cmd,
            cwd=cwd,
            env=env,
            timeout_s=timeout_s,
            low_priority=True,
            max_ram_gb=float(self.config.max_ram_gb),
            min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def _execute_cmake_preset(
        self,
        *,
        preset: str,
        worktree_dir: Path,
        tree_hash: str,
        commit_sha: str,
        cc: str,
        cxx: str,
        cmake_flags: Sequence[str],
        build_targets: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        started = time.monotonic()
        build_dir = self.build_dir_for(preset)

        if tree_hash and self.is_up_to_date(preset, tree_hash):
            return BuildResult(
                preset=preset,
                build_dir=build_dir,
                ok=True,
                skipped=True,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
                elapsed_s=0.0,
                skipped_reason="unchanged_tree_hash",
            )

        build_dir.mkdir(parents=True, exist_ok=True)
        self.ccache_dir.mkdir(parents=True, exist_ok=True)

        env_overrides = {"CC": cc, "CXX": cxx}
        if extra_env:
            env_overrides.update(extra_env)
        env = self._build_env(env_overrides)

        cfg_cmd = [
            *self._base_cmake_configure_cmd(worktree_dir, build_dir),
            f"-DCMAKE_C_COMPILER={cc}",
            f"-DCMAKE_CXX_COMPILER={cxx}",
            *cmake_flags,
        ]
        cfg_res = self._run_guarded_build(
            cfg_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=min(600.0, timeout_s),
            preempt_event=preempt_event,
            stop_event=stop_event,
        )
        if cfg_res.preempted or cfg_res.returncode != 0 or cfg_res.timed_out or cfg_res.oom_killed:
            return BuildResult(
                preset=preset,
                build_dir=build_dir,
                ok=False,
                preempted=cfg_res.preempted,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
                elapsed_s=round(time.monotonic() - started, 3),
                error=cfg_res.output[-4000:] if cfg_res.output else "cmake configure failed",
            )

        build_cmd = ["cmake", "--build", str(build_dir)]
        if build_targets:
            build_cmd.extend(["--target", *build_targets])

        bld_res = self._run_guarded_build(
            build_cmd,
            cwd=worktree_dir,
            env=env,
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )
        if bld_res.preempted or bld_res.returncode != 0 or bld_res.timed_out or bld_res.oom_killed:
            return BuildResult(
                preset=preset,
                build_dir=build_dir,
                ok=False,
                preempted=bld_res.preempted,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
                elapsed_s=round(time.monotonic() - started, 3),
                error=bld_res.output[-4000:] if bld_res.output else "cmake build failed",
            )

        if tree_hash:
            self._write_stamp(
                build_dir,
                preset=preset,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
            )
        return BuildResult(
            preset=preset,
            build_dir=build_dir,
            ok=True,
            skipped=False,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            elapsed_s=round(time.monotonic() - started, 3),
        )

    def build_ephyra_cov(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_ephyra_cov",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="clang-20",
            cxx="clang++-20",
            cmake_flags=[
                "-DCMAKE_C_FLAGS=-fprofile-instr-generate -fcoverage-mapping",
                "-DCMAKE_CXX_FLAGS=-fprofile-instr-generate -fcoverage-mapping",
                "-DAPPEND_CPPFLAGS=-DABORT_ON_FAILED_ASSUME",
                "-DBUILD_GUI=OFF",
                "-DBUILD_DAEMON=OFF",
                "-DBUILD_CLI=OFF",
                "-DENABLE_WALLET=OFF",
                "-DENABLE_IPC=OFF",
                "-DWITH_ZMQ=OFF",
                "-DBUILD_TESTS=ON",
                "-DBUILD_FUZZ_BINARY=OFF",
            ],
            build_targets=EPHYRA_STATIC_TARGETS,
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_ephyra_san(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_ephyra_san",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="clang-20",
            cxx="clang++-20",
            cmake_flags=[
                "-DSANITIZERS=address,undefined",
                "-DCMAKE_C_FLAGS=-ftrivial-auto-var-init=pattern",
                "-DCMAKE_CXX_FLAGS=-ftrivial-auto-var-init=pattern",
                "-DAPPEND_CPPFLAGS=-DABORT_ON_FAILED_ASSUME",
                "-DBUILD_GUI=OFF",
                "-DBUILD_DAEMON=OFF",
                "-DBUILD_CLI=OFF",
                "-DENABLE_WALLET=OFF",
                "-DENABLE_IPC=OFF",
                "-DWITH_ZMQ=OFF",
                "-DBUILD_TESTS=ON",
                "-DBUILD_FUZZ_BINARY=OFF",
            ],
            build_targets=EPHYRA_STATIC_TARGETS,
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_fuzz_nosan(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_fuzz_nosan",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="clang-20",
            cxx="clang++-20",
            cmake_flags=[
                "-DBUILD_FOR_FUZZING=ON",
                "-DSANITIZERS=fuzzer",
            ],
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_fuzz_san(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_fuzz_san",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="clang-20",
            cxx="clang++-20",
            cmake_flags=[
                "-DBUILD_FOR_FUZZING=ON",
                "-DSANITIZERS=fuzzer,address,undefined,float-divide-by-zero,integer",
                "-DAPPEND_CPPFLAGS=-DARENA_DEBUG -DDEBUG_LOCKORDER -DABORT_ON_FAILED_ASSUME",
            ],
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_afl(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_afl",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="afl-clang-lto",
            cxx="afl-clang-lto++",
            cmake_flags=["-DBUILD_FOR_FUZZING=ON"],
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_afl_cmplog(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_afl_cmplog",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="afl-clang-lto",
            cxx="afl-clang-lto++",
            cmake_flags=["-DBUILD_FOR_FUZZING=ON"],
            extra_env={"AFL_LLVM_CMPLOG": "1"},
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_hfuzz(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        from bitcoin_fuzz_lab.engines.honggfuzz_engine import probe_honggfuzz_supported

        supported, reason = probe_honggfuzz_supported()
        if not supported:
            return BuildResult(
                preset="build_hfuzz",
                build_dir=self.build_dir_for("build_hfuzz"),
                ok=True,
                skipped=True,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
                skipped_reason=reason,
            )
        return self._execute_cmake_preset(
            preset="build_hfuzz",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="hfuzz-clang",
            cxx="hfuzz-clang++",
            cmake_flags=["-DBUILD_FOR_FUZZING=ON"],
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_valgrind(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        timeout_s: float = 3600.0,
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> BuildResult:
        return self._execute_cmake_preset(
            preset="build_valgrind",
            worktree_dir=worktree_dir,
            tree_hash=tree_hash,
            commit_sha=commit_sha,
            cc="clang-20",
            cxx="clang++-20",
            cmake_flags=[
                "-DBUILD_FOR_FUZZING=ON",
                "-DBUILD_GUI=OFF",
                "-DWITH_USDT=OFF",
            ],
            timeout_s=timeout_s,
            preempt_event=preempt_event,
            stop_event=stop_event,
        )

    def build_all(
        self,
        worktree_dir: Path,
        *,
        tree_hash: str = "",
        commit_sha: str = "",
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
        telemetry: Any | None = None,
    ) -> dict[str, BuildResult]:
        """Build all enabled presets in dependency order."""
        builders: list[tuple[str, Any]] = []
        if self.config.ephyra_enabled:
            builders.append(("build_ephyra_cov", self.build_ephyra_cov))
            builders.append(("build_ephyra_san", self.build_ephyra_san))
        if self.config.libfuzzer_enabled or self.config.afl_enabled or self.config.honggfuzz_enabled:
            builders.append(("build_fuzz_nosan", self.build_fuzz_nosan))
            builders.append(("build_fuzz_san", self.build_fuzz_san))
        if self.config.afl_enabled:
            builders.append(("build_afl", self.build_afl))
            builders.append(("build_afl_cmplog", self.build_afl_cmplog))
        if self.config.honggfuzz_enabled:
            builders.append(("build_hfuzz", self.build_hfuzz))
        if self.config.valgrind_replay_enabled:
            builders.append(("build_valgrind", self.build_valgrind))

        results: dict[str, BuildResult] = {}
        for name, fn in builders:
            if (preempt_event is not None and preempt_event.is_set()) or (
                stop_event is not None and stop_event.is_set()
            ):
                break
            if telemetry is not None:
                try:
                    telemetry.update_activity(f"build:{name}", target=commit_sha[:12], event="start")
                except Exception:
                    pass
            res = fn(
                worktree_dir,
                tree_hash=tree_hash,
                commit_sha=commit_sha,
                preempt_event=preempt_event,
                stop_event=stop_event,
            )
            results[name] = res
            if not res.skipped:
                tel_str = ""
                if telemetry is not None:
                    try:
                        snap = telemetry.record_sample(f"build:{name}", target=commit_sha[:12], event="done")
                        tel_str = format_snapshot_inline(snap)
                    except Exception:
                        tel_str = ""
                st = "PREEMPTED" if res.preempted else ("OK" if res.ok else "FAIL")
                logger.info(
                    "Build preset %s -> %s (%.1fs%s)",
                    name,
                    st,
                    float(res.elapsed_s),
                    f", {tel_str}" if tel_str else "",
                )
        return results
