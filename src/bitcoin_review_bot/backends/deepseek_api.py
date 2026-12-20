"""DeepSeek / OpenAI-compatible reviewer backend running in an isolated python -I subshell."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bitcoin_review_bot.backends.agy_cli import _WindowsJobObject, _terminate_process_tree
from bitcoin_review_bot.backends.base import (
    PreflightResult,
    ReviewerBackend,
    StageRequest,
    StageResult,
    build_clean_subprocess_env,
    redact_secrets,
)
from bitcoin_review_bot.config import BackendConfig, ConfigError, resolve_secret
from bitcoin_review_bot.http_client import get_json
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

    def _balance_url(self, api_url: str) -> str:
        parsed = urlsplit(api_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError(f"Cannot derive HTTPS balance endpoint from {api_url!r}.")
        return f"https://{parsed.netloc}/user/balance"

    def check_credits(self, *, force: bool = False) -> PreflightResult:
        """Query DeepSeek GET /user/balance (zero tokens) and enforce min_balance."""
        if self.cfg.kind != "deepseek_api":
            return PreflightResult(
                backend_name=self.name,
                ok=True,
                summary="openai_compat (balance endpoint N/A)",
            )
        if not force and not self.cfg.check_credits:
            return PreflightResult(
                backend_name=self.name,
                ok=True,
                summary="preflight disabled",
            )

        _, api_url, _ = self._resolve_endpoint()
        env_var = self.cfg.api_key_env or "DEEPSEEK_API_KEY"
        try:
            api_key = resolve_secret(env_var, required=True)
        except ConfigError as exc:
            return PreflightResult(
                backend_name=self.name,
                ok=False,
                summary="missing API key",
                reason=redact_secrets(str(exc)),
            )

        try:
            balance_url = self._balance_url(api_url)
            data = get_json(
                balance_url,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                },
                provider_label=f"{self.name} balance",
                timeout=15.0,
                max_attempts=2,
            )
        except Exception as exc:
            err = redact_secrets(f"DeepSeek balance check failed: {exc}", [api_key])
            return PreflightResult(
                backend_name=self.name,
                ok=False,
                summary="balance check error",
                reason=err,
            )

        is_available = bool(data.get("is_available"))
        raw_infos = data.get("balance_infos")
        infos = raw_infos if isinstance(raw_infos, list) else []

        parsed_entries: list[tuple[str, float, float, float]] = []
        for entry in infos:
            if not isinstance(entry, dict):
                continue
            currency = str(entry.get("currency") or "USD").strip().upper() or "USD"
            try:
                total = float(entry.get("total_balance"))  # type: ignore[arg-type]
                topped = float(entry.get("topped_up_balance") or 0.0)
                granted = float(entry.get("granted_balance") or 0.0)
            except (TypeError, ValueError):
                continue
            if not (math.isfinite(total) and math.isfinite(topped) and math.isfinite(granted)):
                continue
            parsed_entries.append((currency, total, topped, granted))

        primary = next((e for e in parsed_entries if e[0] == "USD"), None)
        if primary is None and parsed_entries:
            primary = parsed_entries[0]

        detail_parts = [f"is_available={str(is_available).lower()}"]
        for cur, total, topped, granted in parsed_entries:
            detail_parts.append(
                f"{cur}: total={total:.2f} (topped_up={topped:.2f}, granted={granted:.2f})"
            )
        if self.cfg.min_balance > 0.0:
            detail_parts.append(f"min_balance={self.cfg.min_balance:.2f}")
        details = " | ".join(detail_parts)

        if primary is not None:
            cur, total, _, _ = primary
            summary = f"{total:.2f} {cur}"
            if self.cfg.min_balance > 0.0:
                summary += f" (min {self.cfg.min_balance:.2f})"
        else:
            summary = f"is_available={str(is_available).lower()}"

        if not is_available:
            return PreflightResult(
                backend_name=self.name,
                ok=False,
                summary=summary,
                reason="DeepSeek reports is_available=false (insufficient balance).",
                details=details,
            )

        if self.cfg.min_balance > 0.0:
            if primary is None:
                return PreflightResult(
                    backend_name=self.name,
                    ok=False,
                    summary=summary,
                    reason="DeepSeek /user/balance response did not include a numeric total_balance.",
                    details=details,
                )
            cur, total, _, _ = primary
            if total < self.cfg.min_balance:
                return PreflightResult(
                    backend_name=self.name,
                    ok=False,
                    summary=summary,
                    reason=(
                        f"DeepSeek balance {total:.2f} {cur} is below configured floor "
                        f"{self.cfg.min_balance:.2f} {cur}."
                    ),
                    details=details,
                )

        return PreflightResult(
            backend_name=self.name,
            ok=True,
            summary=summary,
            details=details,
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
                "--mode",
                request.mode,
                "--max-rounds",
                str(request.max_rounds),
                "--soft-time-budget",
                str(request.soft_timeout_s),
                "--hard-time-budget",
                str(request.hard_timeout_s),
            ]

            popen_kwargs: dict[str, Any] = {}
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True

            win_job = _WindowsJobObject() if os.name == "nt" else None
            job_assigned = False
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(tmp_path),
                    env=child_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    encoding="utf-8",
                    errors="replace",
                    **popen_kwargs,
                )
                if win_job is not None:
                    job_assigned = win_job.assign(proc)
                try:
                    stdout_text, stderr_text = proc.communicate(timeout=request.hard_timeout_s)
                except subprocess.TimeoutExpired:
                    _terminate_process_tree(proc, win_job=win_job, job_assigned=job_assigned)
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
            finally:
                poll_fn = getattr(proc, "poll", None)
                if proc is not None and callable(poll_fn) and poll_fn() is None:
                    _terminate_process_tree(proc, win_job=win_job, job_assigned=job_assigned)
                if win_job is not None:
                    win_job.close()

            elapsed_s = time.monotonic() - start_time
            data: dict[str, Any] = {}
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
            is_raw_json_mode = request.mode in ("resolve", "repro_json")
            clean_body = (
                raw_body.strip()
                if is_raw_json_mode
                else sanitize_markdown(raw_body, repo_root=request.repo_root).strip()
            )
            clean_body = redact_secrets(clean_body, [api_key])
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

            raw_usage = data.get("usage")
            usage_raw: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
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
                help_wanted=False if is_raw_json_mode else detect_help_wanted(clean_body),
                ok=True,
            )
