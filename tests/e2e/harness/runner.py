"""Opaque-box E2E workspace runner, config.toml writer, and process manager."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .agy_shim import AgyShim
from .certs import CertBundle, generate_localhost_cert
from .gh_shim import GhShim
from .git_factory import SeedRepo
from .mock_deepseek import MockDeepSeekServer
from .mock_github import MockGitHubServer
from .mock_ntfy import MockNtfyServer

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = PROJECT_ROOT / "src"


def resolve_r1_repo_dir() -> Path:
    """Resolve the local bitcoin-agentic-workflow repository path."""
    env_dir = os.environ.get("BITCOIN_AGENTIC_WORKFLOW_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()
    return (PROJECT_ROOT.parent / "bitcoin-agentic-workflow").resolve()


def _toml_val(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, (list, tuple)):
        return "[" + ", ".join(_toml_val(x) for x in val) + "]"
    s = (
        str(val)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\b", "\\b")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\f", "\\f")
        .replace("\r", "\\r")
    )
    s = "".join(f"\\u{ord(ch):04x}" if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in s)
    return f'"{s}"'


class WatchProcess:
    """Bounded Popen handle for `watch` subcommand tests."""

    def __init__(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc
        self._stdout_chunks: list[str] = []
        self._stderr_chunks: list[str] = []
        self._threads: list[threading.Thread] = []
        if proc.stdout is not None:
            t1 = threading.Thread(target=self._drain, args=(proc.stdout, self._stdout_chunks), daemon=True)
            t1.start()
            self._threads.append(t1)
        if proc.stderr is not None:
            t2 = threading.Thread(target=self._drain, args=(proc.stderr, self._stderr_chunks), daemon=True)
            t2.start()
            self._threads.append(t2)

    @staticmethod
    def _drain(stream: Any, target: list[str]) -> None:
        try:
            for line in stream:
                target.append(line)
        except Exception:
            pass

    @property
    def stdout_text(self) -> str:
        return "".join(self._stdout_chunks)

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr_chunks)

    def stop(self, timeout_s: float = 5.0) -> int:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=timeout_s)
        for t in self._threads:
            t.join(timeout=2.0)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
        return int(self.proc.returncode or 0)


class E2EWorkspace:
    """Self-contained opaque-box environment with HTTPS mocks, shims, certs, and seed git repo."""

    def __init__(self, *, owner_repo: str = "BTC4Peace/bitcoin-agentic-workflow") -> None:
        self.owner_repo = owner_repo
        self._tmpdir = tempfile.TemporaryDirectory(prefix="brb_e2e_")
        self.root = Path(self._tmpdir.name).resolve()
        self.certs_dir = self.root / "certs"
        self.seed_dir = self.root / "seed_repo"
        self.clone_dir = self.root / "clone_dir"
        self.work_dir = self.root / "work_dir"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.root / "bin"
        self.shim_state_dir = self.root / "shim_state"
        self.caller_cwd = self.root / "caller_cwd"
        self.caller_cwd.mkdir(parents=True, exist_ok=True)
        self.config_path = self.root / "config.toml"

        self.cert_bundle: CertBundle = generate_localhost_cert(self.certs_dir)
        self.seed_repo = SeedRepo(self.seed_dir, owner_repo=owner_repo)
        self.seed_repo.init()

        self.mock_github = MockGitHubServer(self.cert_bundle).start()
        self.mock_github.state.register_git_repo(owner_repo, self.seed_repo.git_dir)
        self.mock_ntfy = MockNtfyServer(self.cert_bundle).start()
        self.mock_deepseek = MockDeepSeekServer(self.cert_bundle).start()

        self.gh_shim = GhShim(
            self.bin_dir,
            self.shim_state_dir,
            github_url=self.mock_github.url,
            cert_pem=self.cert_bundle.cert_pem,
            default_repo=owner_repo,
        )
        self.agy_shim = AgyShim(self.bin_dir, self.shim_state_dir)
        self._watch_procs: list[WatchProcess] = []
        self._closed = False

    def write_config(
        self,
        *,
        repository: Mapping[str, Any] | None = None,
        ntfy: Mapping[str, Any] | None = None,
        pipeline: Mapping[str, Any] | None = None,
        backends: Mapping[str, Mapping[str, Any]] | None = None,
        raw_toml: str | None = None,
        include_clone_url: bool = True,
    ) -> Path:
        if raw_toml is not None:
            self.config_path.write_text(raw_toml, encoding="utf-8")
            return self.config_path

        repo_cfg: dict[str, Any] = {
            "owner_repo": self.owner_repo,
            "clone_dir": str(self.clone_dir),
            "work_dir": str(self.work_dir),
            "queue_label": "needs-audit",
            "reviewed_label": "audited",
            "help_wanted_label": "help wanted",
            "diff_exclude_paths": [":!src/qt/locale/*.ts"],
            "max_diff_bytes": 200_000,
            "max_draft_bytes": 60_000,
            "github_token_env": "GH_TOKEN",
        }
        if include_clone_url:
            repo_cfg["clone_url"] = f"{self.mock_github.url}/{self.owner_repo}.git"
        if repository:
            repo_cfg.update(repository)

        ntfy_cfg: dict[str, Any] = {
            "url": self.mock_ntfy.url,
            "topic": "e2e-review-wake",
            "token_env": "NTFY_TOKEN",
            "socket_timeout_s": 5.0,
            "reconnect_initial_s": 0.2,
            "reconnect_max_s": 1.0,
        }
        if ntfy:
            ntfy_cfg.update(ntfy)

        pipe_cfg: dict[str, Any] = {
            "audit_a": "deepseek_api",
            "audit_b": "agy_cli",
            "judge": "agy_cli",
            "fallback_on_failure": True,
            "max_rounds_src": 16,
            "max_rounds_other": 10,
            "synth_max_rounds_src": 10,
            "synth_max_rounds_other": 8,
            "audit_soft_timeout_s": 15.0,
            "audit_hard_timeout_s": 25.0,
            "judge_soft_timeout_s": 15.0,
            "judge_hard_timeout_s": 25.0,
            "max_comment_chars": 65_000,
        }
        if pipeline:
            pipe_cfg.update(pipeline)

        backends_cfg: dict[str, dict[str, Any]] = {
            "deepseek_api": {
                "kind": "deepseek_api",
                "model": "deepseek-reasoner",
                "api_url": self.mock_deepseek.chat_url,
                "api_key_env": "DEEPSEEK_API_KEY",
            },
            "agy_cli": {
                "kind": "agy_cli",
                "model": "gemini-neon",
                "cli_path": str(self.agy_shim.exe_path),
                "sandbox": True,
            },
        }
        if backends:
            for bname, bvals in backends.items():
                if bname in backends_cfg:
                    backends_cfg[bname].update(bvals)
                else:
                    backends_cfg[bname] = dict(bvals)

        lines: list[str] = ["[repository]"]
        for k, v in repo_cfg.items():
            lines.append(f"{k} = {_toml_val(v)}")
        lines.append("\n[ntfy]")
        for k, v in ntfy_cfg.items():
            lines.append(f"{k} = {_toml_val(v)}")
        lines.append("\n[pipeline]")
        for k, v in pipe_cfg.items():
            lines.append(f"{k} = {_toml_val(v)}")
        for bname, bvals in backends_cfg.items():
            lines.append(f"\n[backends.{bname}]")
            for k, v in bvals.items():
                lines.append(f"{k} = {_toml_val(v)}")
        lines.append("")
        self.config_path.write_text("\n".join(lines), encoding="utf-8")
        return self.config_path

    def build_env(
        self,
        *,
        overrides: Mapping[str, str] | None = None,
        removals: Sequence[str] = (),
        use_insteadof: bool = True,
    ) -> dict[str, str]:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        src_str = str(SRC_DIR)
        env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing_pp}" if existing_pp else src_str
        env["SSL_CERT_FILE"] = str(self.cert_bundle.cert_pem)
        env["REQUESTS_CA_BUNDLE"] = str(self.cert_bundle.cert_pem)
        env["GIT_SSL_CAINFO"] = str(self.cert_bundle.cert_pem)
        env["GITHUB_API_URL"] = self.mock_github.url
        env["GITHUB_GRAPHQL_URL"] = f"{self.mock_github.url}/graphql"
        env["GITHUB_SERVER_URL"] = self.mock_github.url
        env["GH_TOKEN"] = "ghp_e2e_secret_gh_token_12345"
        env["NTFY_TOKEN"] = "tk_e2e_secret_ntfy_token_12345"
        env["DEEPSEEK_API_KEY"] = "sk-e2e-secret-deepseek-key-12345"
        env["BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER"] = "1"
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"

        if use_insteadof:
            env["GIT_CONFIG_COUNT"] = "2"
            env["GIT_CONFIG_KEY_0"] = f"url.{self.mock_github.url}/.insteadOf"
            env["GIT_CONFIG_VALUE_0"] = "https://github.com/"
            env["GIT_CONFIG_KEY_1"] = f"url.{self.mock_github.url}/.insteadOf"
            env["GIT_CONFIG_VALUE_1"] = "https://x-access-token:ghp_e2e_secret_gh_token_12345@github.com/"

        for rem in removals:
            env.pop(rem, None)
        if overrides:
            env.update(overrides)
        return env

    def run_cli(
        self,
        cli_args: Sequence[str],
        *,
        config_path: Path | None = None,
        timeout_s: float = 30.0,
        env_overrides: Mapping[str, str] | None = None,
        env_removals: Sequence[str] = (),
        cwd: Path | None = None,
        include_config_flag: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if not self.config_path.exists() and config_path is None and include_config_flag:
            self.write_config()
        cfg = config_path or self.config_path
        cmd = [sys.executable, "-m", "bitcoin_review_bot"]
        if include_config_flag:
            cmd.extend(["--config", str(cfg)])
        cmd.extend(cli_args)
        return subprocess.run(
            cmd,
            cwd=str(cwd or self.caller_cwd),
            env=self.build_env(overrides=env_overrides, removals=env_removals),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )

    def start_watch(
        self,
        *,
        config_path: Path | None = None,
        env_overrides: Mapping[str, str] | None = None,
        env_removals: Sequence[str] = (),
    ) -> WatchProcess:
        if not self.config_path.exists() and config_path is None:
            self.write_config()
        cfg = config_path or self.config_path
        cmd = [sys.executable, "-m", "bitcoin_review_bot", "--config", str(cfg), "watch"]
        proc = subprocess.Popen(
            cmd,
            cwd=str(self.caller_cwd),
            env=self.build_env(overrides=env_overrides, removals=env_removals),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
        )
        wp = WatchProcess(proc)
        self._watch_procs.append(wp)
        return wp

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for wp in self._watch_procs:
            wp.stop()
        self._watch_procs.clear()
        self.mock_ntfy.stop()
        self.mock_github.stop()
        self.mock_deepseek.stop()
        time.sleep(0.05)
        self._tmpdir.cleanup()

    def __enter__(self) -> E2EWorkspace:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
