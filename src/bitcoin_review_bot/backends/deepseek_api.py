"""DeepSeek / OpenAI-compatible reviewer backend running in an isolated python -I subshell."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from bitcoin_review_bot.backends.base import (
    ReviewerBackend,
    StageRequest,
    StageResult,
    build_clean_subprocess_env,
    redact_secrets,
)
from bitcoin_review_bot.config import BackendConfig, ConfigError, resolve_secret
from bitcoin_review_bot.models import TokenUsage
from bitcoin_review_bot.prompt import detect_help_wanted, sanitize_markdown

DEFAULT_DEEPSEEK_API_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_DEEPSEEK_MODEL = "deepseek-reasoner"

_WORKER_ALLOWLIST_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
)


class DeepSeekApiBackend(ReviewerBackend):
    """Executes DeepSeek or OpenAI-compatible API audits inside an isolated `python -I` subshell."""

    def __init__(self, name: str, cfg: BackendConfig) -> None:
        super().__init__(name)
        self.cfg = cfg

    def _resolve_endpoint(self) -> tuple[str, str, str]:
        if self.cfg.kind == "openai_compat":
            return (
                "openai_compat",
                self.cfg.api_url.strip(),
                self.cfg.model.strip(),
            )
        return (
            "deepseek_api",
            (self.cfg.api_url or DEFAULT_DEEPSEEK_API_URL).strip(),
            (self.cfg.model or DEFAULT_DEEPSEEK_MODEL).strip(),
        )

    def run_stage(self, request: StageRequest) -> StageResult:
        start_time = time.monotonic()
        provider_kind, api_url, model = self._resolve_endpoint()
        env_var = self.cfg.api_key_env or "DEEPSEEK_API_KEY"

        if not api_url:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=model or "unknown",
                body="",
                usage=TokenUsage(),
                elapsed_s=0.0,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=f"Backend {self.name!r} ({self.cfg.kind}) is missing api_url.",
            )
        if not model:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model="unknown",
                body="",
                usage=TokenUsage(),
                elapsed_s=0.0,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=f"Backend {self.name!r} ({self.cfg.kind}) is missing model.",
            )

        try:
            api_key = resolve_secret(env_var, required=True)
        except ConfigError as exc:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=model,
                body="",
                usage=TokenUsage(),
                elapsed_s=time.monotonic() - start_time,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=str(exc),
            )

        request.work_dir.mkdir(parents=True, exist_ok=True)
        worker_script = Path(__file__).with_name("api_worker.py")

        child_env = build_clean_subprocess_env(
            allowlist_keys=_WORKER_ALLOWLIST_ENV_KEYS,
            extra_strip=(env_var,),
            strip_git_config=True,
            strip_python_env=True,
            extra_env={"AI_API_KEY": api_key},
        )

        with tempfile.TemporaryDirectory(dir=request.work_dir, prefix="ds_worker_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            sys_file = tmp_path / "system_prompt.txt"
            usr_file = tmp_path / "user_content.txt"
            out_json = tmp_path / "result.json"

            sys_file.write_text(request.system_prompt, encoding="utf-8")
            usr_file.write_text(request.user_content, encoding="utf-8")

            cmd = [
                sys.executable,
                "-I",
                str(worker_script),
                "--provider-kind",
                provider_kind,
                "--provider-name",
                self.name,
                "--api-url",
                api_url,
                "--model",
                model,
                "--repo-root",
                str(request.repo_root),
                "--system-file",
                str(sys_file),
                "--user-file",
                str(usr_file),
                "--output-json",
                str(out_json),
                "--max-rounds",
                str(request.max_rounds),
                "--soft-time-budget",
                str(request.soft_timeout_s),
                "--hard-time-budget",
                str(request.hard_timeout_s),
            ]

            proc = subprocess.Popen(
                cmd,
                cwd=str(tmp_path),
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                encoding="utf-8",
                errors="replace",
            )
            try:
                stdout_text, stderr_text = proc.communicate(timeout=request.hard_timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return StageResult(
                    stage_name=request.stage_name,
                    backend_name=self.name,
                    model=model,
                    body="",
                    usage=TokenUsage(),
                    elapsed_s=time.monotonic() - start_time,
                    rounds_used=0,
                    help_wanted=False,
                    ok=False,
                    error=f"{self.name} worker exceeded hard timeout ({request.hard_timeout_s:.1f}s).",
                )

            elapsed_s = time.monotonic() - start_time
            data: dict[str, object] = {}
            if out_json.is_file():
                try:
                    loaded = json.loads(out_json.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        data = loaded
                except (OSError, json.JSONDecodeError):
                    data = {}

            if proc.returncode != 0 or not data.get("ok"):
                err_msg = str(data.get("error") or stderr_text.strip() or stdout_text.strip() or f"exit code {proc.returncode}")
                return StageResult(
                    stage_name=request.stage_name,
                    backend_name=self.name,
                    model=str(data.get("model") or model),
                    body="",
                    usage=TokenUsage(),
                    elapsed_s=elapsed_s,
                    rounds_used=0,
                    help_wanted=False,
                    ok=False,
                    error=redact_secrets(err_msg, [api_key]),
                )

            raw_body = str(data.get("body") or "")
            clean_body = sanitize_markdown(raw_body, repo_root=request.repo_root).strip()
            if not clean_body:
                return StageResult(
                    stage_name=request.stage_name,
                    backend_name=self.name,
                    model=str(data.get("model") or model),
                    body="",
                    usage=TokenUsage(),
                    elapsed_s=elapsed_s,
                    rounds_used=int(data.get("rounds_used") or 0),
                    help_wanted=False,
                    ok=False,
                    error=f"{self.name} produced an empty review response.",
                )

            usage_raw = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            usage = TokenUsage(
                prompt=int(usage_raw.get("prompt") or 0),
                cache_hit=int(usage_raw.get("cache_hit") or 0),
                completion=int(usage_raw.get("completion") or 0),
                reasoning=int(usage_raw.get("reasoning") or 0),
                total=int(usage_raw.get("total") or 0),
                api_calls=int(usage_raw.get("api_calls") or 0),
                tool_calls=int(usage_raw.get("tool_calls") or 0),
            )
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=str(data.get("model") or model),
                body=clean_body,
                usage=usage,
                elapsed_s=float(data.get("elapsed_s") or elapsed_s),
                rounds_used=int(data.get("rounds_used") or 1),
                help_wanted=detect_help_wanted(clean_body),
                ok=True,
            )
