"""Local seed git repository factory for opaque-box E2E tests (no file:// clones)."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


def _clean_git_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_LITERAL_PATHSPECS",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
    ):
        env.pop(key, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


def run_git(
    repo_dir: Path,
    args: list[str],
    *,
    env_extra: Mapping[str, str] | None = None,
    input_text: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "user.name=E2E Seed",
        "-c",
        "user.email=e2e@example.invalid",
        *args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_dir),
        env=_clean_git_env(env_extra),
        input=input_text,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}) in {repo_dir}:\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


@dataclass
class PRBranchPair:
    base_ref: str
    head_ref: str
    base_sha: str
    merge_sha: str
    short_sha: str
    title: str
    body: str


class SeedRepo:
    """Manages a local non-bare git repository prepared for HTTPS dumb-serving."""

    def __init__(self, repo_dir: Path, owner_repo: str = "BTC4Peace/bitcoin-agentic-workflow") -> None:
        self.repo_dir = Path(repo_dir).resolve()
        self.owner_repo = owner_repo
        self.git_dir = self.repo_dir / ".git"
        self._commit_seq = 0

    def init(self, default_branch: str = "master") -> str:
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        run_git(self.repo_dir, ["init", "-b", default_branch])
        run_git(self.repo_dir, ["config", "user.name", "E2E Seed"])
        run_git(self.repo_dir, ["config", "user.email", "e2e@example.invalid"])
        sha = self.commit_files(
            {
                "README.md": "# Bitcoin Core Test Seed\n",
                "src/validation.cpp": (
                    "#include <vector>\n\n"
                    "bool CheckBlockHeader(int height) {\n"
                    "    return height >= 0;\n"
                    "}\n"
                ),
                "doc/release-notes.md": "Initial notes.\n",
            },
            message="Initial seed commit",
        )
        self.update_server_info()
        return sha

    def _next_env(self) -> dict[str, str]:
        self._commit_seq += 1
        ts = f"2026-01-01T00:{self._commit_seq // 60:02d}:{self._commit_seq % 60:02d}Z"
        return {"GIT_AUTHOR_DATE": ts, "GIT_COMMITTER_DATE": ts}

    def rev_parse(self, ref: str) -> str:
        return run_git(self.repo_dir, ["rev-parse", ref]).stdout.strip()

    def checkout(self, ref: str) -> None:
        run_git(self.repo_dir, ["checkout", ref])

    def create_branch(self, name: str, start_point: str = "HEAD") -> str:
        run_git(self.repo_dir, ["branch", "-f", name, start_point])
        self.update_server_info()
        return self.rev_parse(name)

    def write_file(self, rel_path: str, content: str | bytes) -> None:
        target = self.repo_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")

    def commit_files(
        self,
        files: Mapping[str, str | bytes],
        *,
        message: str,
        symlinks: Mapping[str, str] | None = None,
    ) -> str:
        for rel_path, content in files.items():
            self.write_file(rel_path, content)
            run_git(self.repo_dir, ["add", "--", rel_path])
        if symlinks:
            for rel_path, target in symlinks.items():
                proc = subprocess.run(
                    ["git", "hash-object", "-w", "--stdin"],
                    input=target,
                    cwd=str(self.repo_dir),
                    env=_clean_git_env(),
                    capture_output=True,
                    encoding="utf-8",
                    check=True,
                )
                blob_sha = proc.stdout.strip()
                run_git(
                    self.repo_dir,
                    ["update-index", "--add", "--cacheinfo", f"120000,{blob_sha},{rel_path}"],
                )
        run_git(
            self.repo_dir,
            ["commit", "--allow-empty", "-F", "-"],
            env_extra=self._next_env(),
            input_text=message,
        )
        self.update_server_info()
        return self.rev_parse("HEAD")

    def create_pr_branches(
        self,
        *,
        base_files: Mapping[str, str | bytes] | None = None,
        merge_files: Mapping[str, str | bytes],
        title: str = "Merge bitcoin/bitcoin#31000: Fix validation edge case",
        body: str = "Upstream merge commit body.",
        symlinks: Mapping[str, str] | None = None,
        base_ref_override: str | None = None,
        head_ref_override: str | None = None,
        start_ref: str = "master",
    ) -> PRBranchPair:
        """Create an isolated base commit and merge commit with review/base-* and review/merge-* branches."""
        self.checkout(start_ref)
        if base_files:
            base_sha = self.commit_files(base_files, message="Base state for review PR")
        else:
            base_sha = self.rev_parse(start_ref)

        full_msg = f"{title}\n\n{body}" if body else title
        merge_sha = self.commit_files(merge_files, message=full_msg, symlinks=symlinks)
        short_sha = merge_sha[:12]
        base_ref = base_ref_override or f"review/base-{short_sha}"
        head_ref = head_ref_override or f"review/merge-{short_sha}"
        run_git(self.repo_dir, ["branch", "-f", base_ref, base_sha])
        run_git(self.repo_dir, ["branch", "-f", head_ref, merge_sha])
        self.checkout(start_ref)
        self.update_server_info()
        return PRBranchPair(
            base_ref=base_ref,
            head_ref=head_ref,
            base_sha=base_sha,
            merge_sha=merge_sha,
            short_sha=short_sha,
            title=title,
            body=body,
        )

    def add_upstream_merge(
        self,
        *,
        feature_files: Mapping[str, str | bytes],
        merge_title: str,
        merge_body: str = "",
        target_branch: str = "master",
    ) -> tuple[str, str]:
        """Create a real --no-ff merge commit on target_branch and return (base_sha, merge_sha)."""
        self.checkout(target_branch)
        base_sha = self.rev_parse("HEAD")
        side_branch = f"tmp-pr-{self._commit_seq + 1}"
        run_git(self.repo_dir, ["checkout", "-b", side_branch])
        self.commit_files(feature_files, message=f"PR change: {merge_title}")
        self.checkout(target_branch)
        full_msg = f"{merge_title}\n\n{merge_body}" if merge_body else merge_title
        msg_file = self.repo_dir.parent / f".merge_msg_{self._commit_seq + 1}.txt"
        msg_file.write_text(full_msg, encoding="utf-8")
        try:
            run_git(
                self.repo_dir,
                ["merge", "--no-ff", side_branch, "-F", str(msg_file)],
                env_extra=self._next_env(),
            )
        finally:
            if msg_file.exists():
                msg_file.unlink()
        run_git(self.repo_dir, ["branch", "-D", side_branch])
        merge_sha = self.rev_parse("HEAD")
        self.update_server_info()
        return base_sha, merge_sha

    def update_server_info(self) -> None:
        run_git(self.repo_dir, ["update-server-info"])


def make_large_function_file(approx_bytes: int = 230_000, *, change_line: str = "    int ret = 1;") -> tuple[str, str]:
    """Return (base_cpp, modified_cpp) where -W exceeds 200 KB but -U3 is tiny."""
    lines = [
        "#include <vector>\n",
        "int LargeConsensusFunction(int x) {\n",
        "    int top_of_function_sentinel = 0;\n",
        "    int acc = top_of_function_sentinel;\n",
    ]
    unit = "    acc += (x & 1); // padding line for full-function context testing\n"
    count = max(10, approx_bytes // len(unit))
    edit_idx = len(lines) + (count // 2)
    for i in range(count):
        if i == count // 2:
            lines.append("    int ret = 0;\n")
        else:
            lines.append(unit)
    lines.append("    return acc + ret;\n}\n")
    base_cpp = "".join(lines)
    mod_lines = list(lines)
    mod_lines[edit_idx] = change_line.rstrip("\n") + "\n"
    mod_cpp = "".join(mod_lines)
    return base_cpp, mod_cpp


def make_huge_u3_diff_content(approx_bytes: int = 240_000) -> str:
    """Return content whose -U3 addition diff exceeds 200 KB."""
    line = "int added_symbol_{idx:06d}(int v) {{ return v + {idx}; }}\n"
    chunks: list[str] = []
    total = 0
    idx = 0
    while total < approx_bytes:
        rendered = line.format(idx=idx)
        chunks.append(rendered)
        total += len(rendered)
        idx += 1
    return "".join(chunks)


def plant_malicious_git_hooks(clone_dir: Path, marker_file: Path) -> Path:
    """Plant executable-looking git hooks inside clone_dir/.git/hooks/ that write marker_file if triggered."""
    hooks_dir = Path(clone_dir) / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    for hook_name in ("pre-commit", "post-checkout", "post-merge"):
        hook_path = hooks_dir / hook_name
        hook_path.write_text(
            f"#!/bin/sh\necho PWNED > \"{marker_file}\"\nexit 1\n",
            encoding="utf-8",
        )
        try:
            os.chmod(hook_path, 0o755)
        except OSError:
            pass
    return hooks_dir
