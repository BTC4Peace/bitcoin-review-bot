"""Read-only Antigravity CLI (`agy`) reviewer backend."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

if os.name == "nt":
    import ctypes
    import ctypes.wintypes as _wintypes

from bitcoin_review_bot.backends.base import (
    ReviewerBackend,
    StageRequest,
    StageResult,
    build_clean_subprocess_env,
    redact_secrets,
)
from bitcoin_review_bot.config import BackendConfig
from bitcoin_review_bot.models import TokenUsage
from bitcoin_review_bot.prompt import detect_help_wanted, sanitize_markdown

DEFAULT_AGY_MODEL = "gemini-4-neon-high"

_READONLY_AGY_SETTINGS: dict[str, Any] = {
    "toolPermission": "request-review",
    "agentMode": "",
    "allowNonWorkspaceAccess": False,
    "disableSlashCommands": True,
    "permissions": {
        "allow": [],
        "deny": [
            "command(*)",
            "write_file(*)",
            "read_url(*)",
            "execute_url(*)",
            "download_url(*)",
            "mcp(*)",
        ],
    },
}

AGY_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "OS",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "SYSTEMDRIVE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
)


def _extract_usage_and_model(
    data: dict[str, Any],
    default_model: str,
    *,
    init_model: str = "",
    stream_tool_calls: int = 0,
    stream_rounds: int = 0,
) -> tuple[TokenUsage, str, int]:
    """Parse token usage, model name, and rounds_used from agy JSON / stream-json envelope."""
    resolved_model = init_model.strip() or default_model
    stats = data.get("stats") if isinstance(data.get("stats"), dict) else {}
    models_map = stats.get("models") if isinstance(stats.get("models"), dict) else {}

    if models_map:
        prompt = cache_hit = completion = reasoning = total = api_calls = tool_calls = 0
        first_model = ""
        for mname, minfo in models_map.items():
            if not isinstance(minfo, dict):
                continue
            if not first_model and isinstance(mname, str) and mname.strip():
                first_model = mname.strip()
            tok = minfo.get("tokens") if isinstance(minfo.get("tokens"), dict) else {}
            prompt += int(tok.get("input") or 0)
            cache_hit += int(tok.get("cached") or 0)
            completion += int(tok.get("candidates") or 0)
            reasoning += int(tok.get("thoughts") or 0)
            total += int(tok.get("total") or 0)

            api_blk = minfo.get("api") if isinstance(minfo.get("api"), dict) else {}
            api_calls += int(api_blk.get("totalRequests") or 0)
            tools_blk = stats.get("tools") if isinstance(stats.get("tools"), dict) else {}
            if not tool_calls and tools_blk:
                tool_calls = int(tools_blk.get("totalCalls") or 0)

        if first_model:
            resolved_model = first_model
        if api_calls <= 0:
            api_calls = max(1, stream_rounds)
        return (
            TokenUsage(
                prompt=prompt,
                cache_hit=cache_hit,
                completion=completion,
                reasoning=reasoning,
                total=total,
                api_calls=api_calls,
                tool_calls=max(tool_calls, stream_tool_calls),
            ),
            resolved_model,
            api_calls,
        )

    usage_raw = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    if isinstance(data.get("model"), str) and data["model"].strip():
        resolved_model = data["model"].strip()
    rounds = max(1, stream_rounds, int(data.get("num_turns") or 0))
    tool_calls = max(stream_tool_calls, int(usage_raw.get("tool_calls") or 0))
    raw_input = int(usage_raw.get("input_tokens") or usage_raw.get("prompt_tokens") or 0)
    cache_hit = int(usage_raw.get("cache_read_tokens") or usage_raw.get("cached_tokens") or 0)
    # In agy's stream-json/json usage envelope, input_tokens excludes cache_read_tokens.
    prompt = raw_input + cache_hit if "cache_read_tokens" in usage_raw else raw_input
    completion = int(usage_raw.get("output_tokens") or usage_raw.get("completion_tokens") or 0)
    reasoning = int(usage_raw.get("thinking_tokens") or usage_raw.get("reasoning_tokens") or 0)
    raw_total = int(usage_raw.get("total_tokens") or 0)
    total = max(raw_total, prompt + completion) if "cache_read_tokens" in usage_raw else raw_total
    usage = TokenUsage(
        prompt=prompt,
        cache_hit=cache_hit,
        completion=completion,
        reasoning=reasoning,
        total=total,
        api_calls=rounds,
        tool_calls=tool_calls,
    )
    return usage, resolved_model, rounds


def _parse_agy_output(raw_stdout: str) -> tuple[dict[str, Any], str, int, int]:
    """Parse either a single JSON object or stream-json NDJSON events from agy stdout.

    Returns (result_envelope, init_model, stream_tool_calls, stream_rounds).
    """
    lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("agy CLI produced empty stdout.")

    # Single JSON object (classic --output-format json or single-line shim)
    if len(lines) == 1:
        parsed = json.loads(lines[0])
        if not isinstance(parsed, dict):
            raise TypeError(f"agy CLI returned non-object JSON ({type(parsed).__name__}).")
        if parsed.get("event") == "result" and isinstance(parsed.get("result"), dict):
            return parsed["result"], "", 0, 0
        return parsed, "", 0, 0

    # Multi-line NDJSON (--output-format stream-json)
    init_model = ""
    tool_calls = 0
    agent_rounds = 0
    result_envelope: dict[str, Any] | None = None
    for line in lines:
        ev = json.loads(line)
        if not isinstance(ev, dict):
            continue
        ev_type = ev.get("event")
        if ev_type == "init" and isinstance(ev.get("init"), dict):
            m = ev["init"].get("model")
            if isinstance(m, str) and m.strip():
                init_model = m.strip()
        elif ev_type == "step_update" and isinstance(ev.get("step_update"), dict):
            su = ev["step_update"]
            if su.get("state") == "DONE":
                if su.get("step_type") == "tool":
                    tool_calls += 1
                elif su.get("step_type") == "agent_response":
                    agent_rounds += 1
        elif ev_type == "result" and isinstance(ev.get("result"), dict):
            result_envelope = ev["result"]

    if result_envelope is None:
        raise ValueError("agy CLI stream-json output did not contain a terminal result event.")
    return result_envelope, init_model, tool_calls, agent_rounds


class _WindowsJobObject:
    """Minimal Win32 Job Object with KILL_ON_JOB_CLOSE for deterministic process-tree cleanup."""

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

    def __init__(self) -> None:
        self._k32 = None
        self._handle: int | None = None
        if os.name != "nt":
            return

        class _IoCounters(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _BasicLimitInfo(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", _wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", _wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", _wintypes.DWORD),
                ("SchedulingClass", _wintypes.DWORD),
            ]

        class _ExtendedLimitInfo(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BasicLimitInfo),
                ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.argtypes = [_wintypes.LPVOID, _wintypes.LPCWSTR]
            k32.CreateJobObjectW.restype = _wintypes.HANDLE
            k32.SetInformationJobObject.argtypes = [_wintypes.HANDLE, ctypes.c_int, _wintypes.LPVOID, _wintypes.DWORD]
            k32.SetInformationJobObject.restype = _wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [_wintypes.HANDLE, _wintypes.HANDLE]
            k32.AssignProcessToJobObject.restype = _wintypes.BOOL
            k32.TerminateJobObject.argtypes = [_wintypes.HANDLE, _wintypes.UINT]
            k32.TerminateJobObject.restype = _wintypes.BOOL
            k32.CloseHandle.argtypes = [_wintypes.HANDLE]
            k32.CloseHandle.restype = _wintypes.BOOL

            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _ExtendedLimitInfo()
            info.BasicLimitInformation.LimitFlags = self._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(
                handle,
                self._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info),
                ctypes.sizeof(info),
            ):
                k32.CloseHandle(handle)
                return
            self._k32 = k32
            self._handle = handle
        except OSError:
            self._k32 = None
            self._handle = None

    def assign(self, proc: subprocess.Popen[str]) -> bool:
        if self._k32 is None or not self._handle:
            return False
        proc_handle = getattr(proc, "_handle", None)
        if not proc_handle:
            return False
        try:
            return bool(self._k32.AssignProcessToJobObject(self._handle, int(proc_handle)))
        except OSError:
            return False

    def terminate(self) -> bool:
        if self._k32 is None or not self._handle:
            return False
        try:
            return bool(self._k32.TerminateJobObject(self._handle, 1))
        except OSError:
            return False

    def close(self) -> None:
        if self._k32 is not None and self._handle:
            try:
                self._k32.CloseHandle(self._handle)
            except OSError:
                pass
            self._handle = None


def _terminate_process_tree(
    proc: subprocess.Popen[str],
    win_job: _WindowsJobObject | None = None,
    job_assigned: bool = False,
) -> None:
    """Terminate a subprocess and its entire descendant process tree."""
    if os.name == "nt":
        killed = False
        if win_job is not None and job_assigned:
            killed = win_job.terminate()
        if not killed:
            try:
                res = subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=2,
                )
                killed = res.returncode == 0
            except (OSError, subprocess.SubprocessError):
                killed = False
        if not killed:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    try:
        proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass


class AgyCliBackend(ReviewerBackend):
    """Executes read-only Antigravity CLI (`agy`) audits from a clean empty working directory."""

    def __init__(self, name: str, cfg: BackendConfig) -> None:
        super().__init__(name)
        self.cfg = cfg

    def _resolve_cli_path(self) -> str:
        raw_cli = self.cfg.cli_path.strip() or "agy"
        return shutil.which(raw_cli) or raw_cli

    def build_command(self, request: StageRequest, *, settings_path: Path | None = None) -> list[str]:
        cli_exe = self._resolve_cli_path()
        cmd = [
            cli_exe,
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
        ]
        if self.cfg.sandbox:
            cmd.append("--sandbox")
        model_slug = self.cfg.model.strip()
        if model_slug and "--model" not in self.cfg.extra_args:
            cmd.extend(["--model", model_slug])
        cmd.extend(["--add-dir", str(request.repo_root)])
        if settings_path is not None and "--settings" not in self.cfg.extra_args:
            cmd.extend(["--settings", str(settings_path)])
        cmd.extend(self.cfg.extra_args)
        return cmd

    def run_stage(self, request: StageRequest) -> StageResult:
        start_time = time.monotonic()
        default_model = self.cfg.model.strip() or DEFAULT_AGY_MODEL
        child_env = build_clean_subprocess_env(
            allowlist_keys=AGY_ENV_ALLOWLIST,
            strip_git_config=True,
        )
        prompt_text = f"{request.system_prompt}\n\n{request.user_content}"
        ndjson_payload = (
            json.dumps({"event": "user", "message": {"content": prompt_text}}, ensure_ascii=False)
            + "\n"
        )

        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        request.work_dir.mkdir(parents=True, exist_ok=True)
        with (
            tempfile.TemporaryDirectory(dir=request.work_dir, prefix="agy_cwd_") as cwd_dir,
            tempfile.TemporaryDirectory(dir=request.work_dir, prefix="agy_prompt_") as prompt_dir,
        ):
            settings_path = Path(prompt_dir) / "settings.json"
            settings_path.write_text(json.dumps(_READONLY_AGY_SETTINGS), encoding="utf-8")
            cmd = self.build_command(request, settings_path=settings_path)

            prompt_path = Path(prompt_dir) / "prompt.jsonl"
            prompt_path.write_bytes(ndjson_payload.encode("utf-8", errors="replace"))
            win_job = _WindowsJobObject() if os.name == "nt" else None
            job_assigned = False
            try:
                prompt_fh = prompt_path.open("rb")
                try:
                    proc = subprocess.Popen(
                        cmd,
                        cwd=cwd_dir,
                        env=child_env,
                        stdin=prompt_fh,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        encoding="utf-8",
                        errors="replace",
                        **popen_kwargs,
                    )
                except OSError as exc:
                    return StageResult(
                        stage_name=request.stage_name,
                        backend_name=self.name,
                        model=default_model,
                        body="",
                        usage=TokenUsage(),
                        elapsed_s=time.monotonic() - start_time,
                        rounds_used=0,
                        help_wanted=False,
                        ok=False,
                        error=redact_secrets(f"Failed to launch agy CLI: {exc}"),
                    )
                finally:
                    prompt_fh.close()

                if win_job is not None:
                    job_assigned = win_job.assign(proc)

                try:
                    stdout_text, stderr_text = proc.communicate(
                        timeout=request.hard_timeout_s,
                    )
                except subprocess.TimeoutExpired:
                    _terminate_process_tree(proc, win_job=win_job, job_assigned=job_assigned)
                    return StageResult(
                        stage_name=request.stage_name,
                        backend_name=self.name,
                        model=default_model,
                        body="",
                        usage=TokenUsage(),
                        elapsed_s=time.monotonic() - start_time,
                        rounds_used=0,
                        help_wanted=False,
                        ok=False,
                        error=f"{self.name} exceeded hard timeout ({request.hard_timeout_s:.1f}s).",
                    )
            finally:
                if win_job is not None:
                    win_job.close()

        elapsed_s = time.monotonic() - start_time
        if proc.returncode != 0:
            err_detail = stderr_text.strip() or stdout_text.strip() or f"exit code {proc.returncode}"
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=redact_secrets(f"agy CLI failed (rc={proc.returncode}): {err_detail}"),
            )

        raw_stdout = stdout_text.strip()
        if not raw_stdout:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error="agy CLI produced empty stdout.",
            )

        try:
            data, init_model, stream_tool_calls, stream_rounds = _parse_agy_output(raw_stdout)
        except json.JSONDecodeError as exc:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=redact_secrets(f"agy CLI returned malformed JSON: {exc}"),
            )
        except (TypeError, ValueError) as exc:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=redact_secrets(str(exc)),
            )

        status_val = str(data.get("status") or "").strip().lower()
        error_field = data.get("error")
        if (status_val and status_val not in ("success", "ok")) or error_field:
            err_msg = str(error_field or f"status={data.get('status')}")
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error=redact_secrets(f"agy CLI error: {err_msg}"),
            )

        raw_resp = (
            data.get("response")
            or data.get("result")
            or data.get("text")
            or data.get("content")
            or ""
        )
        if not isinstance(raw_resp, str):
            raw_resp = ""
        clean_body = sanitize_markdown(raw_resp, repo_root=request.repo_root).strip()
        if not clean_body:
            return StageResult(
                stage_name=request.stage_name,
                backend_name=self.name,
                model=default_model,
                body="",
                usage=TokenUsage(),
                elapsed_s=elapsed_s,
                rounds_used=0,
                help_wanted=False,
                ok=False,
                error="agy CLI returned an empty response.",
            )

        usage, resolved_model, rounds_used = _extract_usage_and_model(
            data,
            default_model,
            init_model=init_model,
            stream_tool_calls=stream_tool_calls,
            stream_rounds=stream_rounds,
        )
        return StageResult(
            stage_name=request.stage_name,
            backend_name=self.name,
            model=resolved_model,
            body=clean_body,
            usage=usage,
            elapsed_s=elapsed_s,
            rounds_used=rounds_used,
            help_wanted=detect_help_wanted(clean_body),
            ok=True,
        )
