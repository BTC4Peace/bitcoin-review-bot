"""LLM author provider backends for Part 2 Ephyra harness hill-climbing."""

from __future__ import annotations

import http.client
import json
import math
import os
import re
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig
from bitcoin_fuzz_lab.process_guard import STRIPPED_SECRET_ENV_KEYS, redact_secrets

DEFAULT_DEEPSEEK_API_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_DEEPSEEK_MODEL = "deepseek-reasoner"
DEFAULT_AGY_MODEL = "gemini-4-neon-high"
MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_RETRY_AFTER_RE = re.compile(r"^\d+(?:\.\d+)?$")

# Explicit environment allowlist for the `agy` CLI subprocess.
# Note: fuzz/build subprocesses use clean_fuzz_env() which strips XDG_* and sets HOME=/nonexistent;
# only the `agy` CLI process itself receives XDG_* for its own OAuth/session state.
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

_AGY_FORCE_STRIP_UPPER: frozenset[str] = frozenset(
    k.upper()
    for k in STRIPPED_SECRET_ENV_KEYS
    if not k.upper().startswith("XDG_")
)

_AGY_AUTHOR_SETTINGS: dict[str, Any] = {
    "toolPermission": "request-review",
    "agentMode": "",
    "allowNonWorkspaceAccess": False,
    "disableSlashCommands": True,
    "useG1Credits": False,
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so API credentials are never forwarded cross-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect refused ({msg})",
            headers,
            fp,
        )


@dataclass(frozen=True, slots=True)
class CreditCheckResult:
    """Result of a zero-token pre-campaign credit or quota check."""

    backend: str
    ok: bool
    summary: str
    reason: str = ""
    retry_after_utc: str = ""
    details: str = ""
    balance_usd: float | None = None
    quota_5h: float | None = None
    quota_weekly: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "ok": self.ok,
            "summary": self.summary,
            "reason": self.reason,
            "retry_after_utc": self.retry_after_utc,
            "details": self.details,
            "balance_usd": self.balance_usd,
            "quota_5h": self.quota_5h,
            "quota_weekly": self.quota_weekly,
        }


@dataclass(slots=True)
class AuthorTurnResult:
    """Result of a single LLM authoring round."""

    ok: bool
    backend: str
    model: str
    raw_text: str = ""
    proposed_files: dict[str, str] = field(default_factory=dict)
    prompt_tokens: int = 0
    cache_hit_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    total_tokens: int = 0
    estimated_usd: float = 0.0
    elapsed_s: float = 0.0
    error: str = ""
    notes: str = ""
    preempted: bool = False


def _validate_https_url(url: str, *, label: str = "API URL") -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{label} must be a non-empty HTTPS URL.")
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{label} contains invalid whitespace or control characters.")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Refusing non-HTTPS {label}: {cleaned!r}")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{label} is missing hostname: {cleaned!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{label} must not contain userinfo.")
    return cleaned


def _https_request_json(
    method: str,
    url: str,
    headers: Mapping[str, str],
    payload: Mapping[str, Any] | None = None,
    *,
    label: str = "API",
    timeout: float = 30.0,
    max_attempts: int = 2,
    secrets: Sequence[str] = (),
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, Any]:
    validated_url = _validate_https_url(url, label=label)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if opener is None:
        ctx = ssl.create_default_context()
        active_opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
    else:
        active_opener = opener

    last_err = ""
    for attempt in range(1, max(1, max_attempts) + 1):
        req = urllib.request.Request(
            validated_url,
            data=data,
            method=method,
            headers=dict(headers),
        )
        try:
            with active_opener.open(req, timeout=float(timeout)) as resp:
                raw = resp.read(MAX_API_RESPONSE_BYTES + 1)
                if len(raw) > MAX_API_RESPONSE_BYTES:
                    raise RuntimeError(f"{label} response exceeded size limit.")
                decoded = json.loads(raw.decode("utf-8"))
                if not isinstance(decoded, dict):
                    raise RuntimeError(
                        f"{label} returned non-object JSON ({type(decoded).__name__})."
                    )
                return decoded
        except urllib.error.HTTPError as exc:
            try:
                body = (
                    exc.read(500).decode("utf-8", errors="replace")
                    if getattr(exc, "fp", None) is not None
                    else str(exc.reason)
                )
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            last_err = redact_secrets(f"HTTP {exc.code}: {body}", secrets)
            if exc.code in _RETRYABLE_STATUS_CODES and attempt < max_attempts:
                wait = float(attempt * 2)
                if exc.code == 429 and exc.headers:
                    ra = (exc.headers.get("Retry-After") or "").strip()
                    if _RETRY_AFTER_RE.fullmatch(ra):
                        val = float(ra)
                        if math.isfinite(val):
                            wait = max(0.05, min(val, 15.0))
                time.sleep(wait)
                continue
            raise RuntimeError(last_err) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            http.client.HTTPException,
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            last_err = redact_secrets(str(exc), secrets)
            if attempt < max_attempts:
                time.sleep(float(attempt * 2))
                continue
            raise RuntimeError(last_err) from exc

    raise RuntimeError(last_err or f"{label} request failed.")


def estimate_usd_cost(
    *,
    model: str,
    prompt_tokens: int,
    cache_hit_tokens: int,
    completion_tokens: int,
) -> float:
    """Estimate USD cost for DeepSeek / OpenAI-compatible token counts."""
    p = max(0, int(prompt_tokens))
    hit = min(p, max(0, int(cache_hit_tokens)))
    miss = max(0, p - hit)
    out = max(0, int(completion_tokens))

    m = (model or "").strip().lower()
    if "reasoner" in m or "r1" in m:
        hit_per_m = 0.14
        miss_per_m = 0.55
        out_per_m = 2.19
    elif "deepseek" in m:
        hit_per_m = 0.07
        miss_per_m = 0.27
        out_per_m = 1.10
    else:
        hit_per_m = 0.15
        miss_per_m = 0.50
        out_per_m = 1.50

    usd = (hit * hit_per_m + miss * miss_per_m + out * out_per_m) / 1_000_000.0
    return round(usd, 6)


_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*\n(\{.*?\})\s*\n```", re.DOTALL | re.IGNORECASE)
_FENCED_FILE_RE = re.compile(
    r"(?:^|\n)(?:(?://|#|--)\s*FILE:\s*([^\n`]+?)\s*\n)?```([A-Za-z0-9_./:-]+)?\n(.*?)\n```",
    re.DOTALL,
)


def parse_proposed_files(raw_text: str) -> dict[str, str]:
    """Extract proposed `{rel_path: content}` edits from LLM JSON or fenced blocks."""
    text = (raw_text or "").strip()
    if not text:
        return {}

    candidates: list[str] = []
    if text.startswith("{"):
        candidates.append(text)
    for m in _FENCED_JSON_RE.finditer(text):
        candidates.append(m.group(1).strip())

    for cand in candidates:
        try:
            obj = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("files"), dict):
            parsed: dict[str, str] = {}
            for path_key, body_val in obj["files"].items():
                if isinstance(path_key, str) and isinstance(body_val, str) and path_key.strip():
                    parsed[path_key.strip()] = body_val
            if parsed:
                return parsed

    # Fallback: `// FILE: path` or ```lang:path/to/file
    files_out: dict[str, str] = {}
    for m in _FENCED_FILE_RE.finditer(text):
        header_path = (m.group(1) or "").strip()
        fence_info = (m.group(2) or "").strip()
        body = m.group(3)
        rel_path = ""
        if header_path:
            rel_path = header_path
        elif ":" in fence_info:
            _, _, suffix = fence_info.partition(":")
            if suffix.strip():
                rel_path = suffix.strip()
        elif "/" in fence_info or fence_info.endswith((".rs", ".toml", ".md")):
            rel_path = fence_info
        if rel_path:
            files_out[rel_path] = body + ("\n" if not body.endswith("\n") else "")
    return files_out


class BaseAuthorBackend(ABC):
    """Abstract interface for Part 2 LLM harness authoring backends."""

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def check_credits(self, *, force: bool = False) -> CreditCheckResult:
        """Execute zero-token credit/quota preflight check."""

    @abstractmethod
    def generate_round(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        workspace_dir: Path,
        timeout_s: float = 300.0,
        preempt_event: threading.Event | None = None,
    ) -> AuthorTurnResult:
        """Run one authoring turn and return proposed staged files and usage."""


class OpenAICompatAuthorBackend(BaseAuthorBackend):
    """DeepSeek / OpenAI-compatible HTTPS API authoring backend."""

    def __init__(
        self,
        *,
        kind: str = "deepseek_api",
        api_url: str = DEFAULT_DEEPSEEK_API_URL,
        model: str = DEFAULT_DEEPSEEK_MODEL,
        api_key_env: str = "DEEPSEEK_API_KEY",  # noqa: S107
        min_balance: float = 1.00,
        api_key: str = "",
        environ: Mapping[str, str] | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        normalized_kind = (kind or "deepseek_api").strip().lower()
        if normalized_kind not in ("deepseek_api", "openai_compat"):
            raise ValueError(f"Unsupported OpenAI-compatible backend kind: {kind!r}")
        super().__init__(normalized_kind)
        self.kind = normalized_kind
        self.api_url = _validate_https_url(
            api_url or DEFAULT_DEEPSEEK_API_URL,
            label=f"{normalized_kind} api_url",
        )
        self.model = (model or DEFAULT_DEEPSEEK_MODEL).strip()
        self.api_key_env = (api_key_env or "DEEPSEEK_API_KEY").strip()
        self.min_balance = float(min_balance)
        self._explicit_api_key = api_key.strip()
        self._environ = os.environ if environ is None else environ
        self._opener = opener

    def _resolve_api_key(self) -> str:
        if self._explicit_api_key:
            return self._explicit_api_key
        val = (self._environ.get(self.api_key_env) or "").strip()
        if not val and self.api_key_env != "DEEPSEEK_API_KEY" and self.kind == "deepseek_api":  # noqa: S105
            val = (self._environ.get("DEEPSEEK_API_KEY") or "").strip()
        return val

    def _balance_url(self) -> str:
        parsed = urllib.parse.urlsplit(self.api_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError(f"Cannot derive HTTPS balance URL from {self.api_url!r}")
        return f"https://{parsed.netloc}/user/balance"

    def check_credits(self, *, force: bool = False) -> CreditCheckResult:
        del force
        if self.kind != "deepseek_api":
            return CreditCheckResult(
                backend=self.name,
                ok=True,
                summary="openai_compat (balance endpoint N/A)",
            )

        api_key = self._resolve_api_key()
        if not api_key:
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="missing API key",
                reason=f"Environment variable {self.api_key_env} is not set.",
            )

        try:
            balance_url = self._balance_url()
            data = _https_request_json(
                "GET",
                balance_url,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                },
                label=f"{self.name} balance",
                timeout=15.0,
                max_attempts=2,
                secrets=[api_key],
                opener=self._opener,
            )
        except Exception as exc:
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="balance check error",
                reason=redact_secrets(f"DeepSeek balance check failed: {exc}", [api_key]),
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
        if self.min_balance > 0.0:
            detail_parts.append(f"min_balance={self.min_balance:.2f}")
        details = " | ".join(detail_parts)

        balance_usd: float | None = primary[1] if primary is not None else None
        if primary is not None:
            cur, total, _, _ = primary
            summary = f"{total:.2f} {cur}"
            if self.min_balance > 0.0:
                summary += f" (min {self.min_balance:.2f})"
        else:
            summary = f"is_available={str(is_available).lower()}"

        if not is_available:
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary=summary,
                reason="DeepSeek reports is_available=false (insufficient balance).",
                details=details,
                balance_usd=balance_usd,
            )

        if self.min_balance > 0.0:
            if primary is None:
                return CreditCheckResult(
                    backend=self.name,
                    ok=False,
                    summary=summary,
                    reason="DeepSeek /user/balance response lacked numeric total_balance.",
                    details=details,
                )
            cur, total, _, _ = primary
            if total < self.min_balance:
                return CreditCheckResult(
                    backend=self.name,
                    ok=False,
                    summary=summary,
                    reason=(
                        f"DeepSeek balance {total:.2f} {cur} is below configured floor "
                        f"{self.min_balance:.2f} {cur}."
                    ),
                    details=details,
                    balance_usd=total,
                )

        return CreditCheckResult(
            backend=self.name,
            ok=True,
            summary=summary,
            details=details,
            balance_usd=balance_usd,
        )

    def generate_round(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        workspace_dir: Path,
        timeout_s: float = 300.0,
        preempt_event: threading.Event | None = None,
    ) -> AuthorTurnResult:
        del workspace_dir
        started = time.monotonic()
        if preempt_event is not None and preempt_event.is_set():
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                error="Preempted before LLM request.",
                preempted=True,
            )

        api_key = self._resolve_api_key()
        if not api_key:
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                error=f"Environment variable {self.api_key_env} is not set.",
            )

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
        }
        try:
            resp = _https_request_json(
                "POST",
                self.api_url,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                payload=payload,
                label=self.name,
                timeout=max(5.0, float(timeout_s)),
                max_attempts=2,
                secrets=[api_key],
                opener=self._opener,
            )
        except Exception as exc:
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                elapsed_s=time.monotonic() - started,
                error=redact_secrets(str(exc), [api_key]),
            )

        if resp.get("error"):
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=str(resp.get("model") or self.model),
                elapsed_s=time.monotonic() - started,
                error=redact_secrets(f"{self.name} API error: {resp['error']}", [api_key]),
            )

        choices = resp.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=str(resp.get("model") or self.model),
                elapsed_s=time.monotonic() - started,
                error=f"{self.name} returned no choices.",
            )

        msg = choices[0].get("message")
        if not isinstance(msg, dict):
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=str(resp.get("model") or self.model),
                elapsed_s=time.monotonic() - started,
                error=f"{self.name} returned malformed message object.",
            )

        raw_text = str(msg.get("content") or "").strip()
        usage_raw = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
        prompt_details = (
            usage_raw.get("prompt_tokens_details")
            if isinstance(usage_raw.get("prompt_tokens_details"), dict)
            else {}
        )
        completion_details = (
            usage_raw.get("completion_tokens_details")
            if isinstance(usage_raw.get("completion_tokens_details"), dict)
            else {}
        )
        prompt_tokens = int(usage_raw.get("prompt_tokens") or 0)
        cache_hit = int(
            usage_raw.get("prompt_cache_hit_tokens")
            or prompt_details.get("cached_tokens")
            or 0
        )
        completion_tokens = int(usage_raw.get("completion_tokens") or 0)
        reasoning_tokens = int(completion_details.get("reasoning_tokens") or 0)
        total_tokens = int(usage_raw.get("total_tokens") or (prompt_tokens + completion_tokens))
        resolved_model = str(resp.get("model") or self.model).strip() or self.model
        spent = estimate_usd_cost(
            model=resolved_model,
            prompt_tokens=prompt_tokens,
            cache_hit_tokens=cache_hit,
            completion_tokens=completion_tokens,
        )
        proposed_files = parse_proposed_files(raw_text)

        return AuthorTurnResult(
            ok=bool(raw_text),
            backend=self.name,
            model=resolved_model,
            raw_text=raw_text,
            proposed_files=proposed_files,
            prompt_tokens=prompt_tokens,
            cache_hit_tokens=cache_hit,
            completion_tokens=completion_tokens,
            reasoning_tokens=reasoning_tokens,
            total_tokens=total_tokens,
            estimated_usd=spent,
            elapsed_s=time.monotonic() - started,
            error="" if raw_text else f"{self.name} returned empty content.",
        )


def _build_agy_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Construct clean subprocess environment for `agy` CLI using AGY_ENV_ALLOWLIST."""
    source = os.environ if base_env is None else base_env
    allow_upper = {k.upper() for k in AGY_ENV_ALLOWLIST}
    cleaned: dict[str, str] = {}
    for key, val in source.items():
        key_up = key.upper()
        if key_up in _AGY_FORCE_STRIP_UPPER:
            continue
        if key_up.startswith("GIT_CONFIG") or key_up in ("GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF"):
            continue
        if key_up in allow_upper:
            cleaned[key] = val
    return cleaned


def _select_agy_quota_groups(groups: list[dict[str, Any]], model: str) -> list[dict[str, Any]]:
    if not groups:
        return []
    m = model.strip().lower()
    is_gemini = ("gemini" in m) or ("orchestrator" in m)
    is_3p = any(tok in m for tok in ("claude", "gpt", "opus", "sonnet", "haiku", "fable", "astra"))

    matched: list[dict[str, Any]] = []
    for grp in groups:
        gname = str(grp.get("name") or "").lower()
        gdesc = str(grp.get("description") or "").lower()
        buckets = grp.get("buckets") if isinstance(grp.get("buckets"), list) else []
        bucket_ids = [str(b.get("id") or "").lower() for b in buckets if isinstance(b, dict)]

        if is_gemini and ("gemini" in gname or any(bid.startswith("gemini-") for bid in bucket_ids)):
            matched.append(grp)
        elif is_3p and (
            "claude" in gname
            or "gpt" in gname
            or any(bid.startswith("3p-") for bid in bucket_ids)
        ):
            matched.append(grp)
        elif m and (m in gdesc or m.replace("-", " ") in gdesc):
            matched.append(grp)

    return matched if matched else groups


def _parse_agy_output(raw_stdout: str) -> tuple[dict[str, Any], str]:
    lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("agy CLI produced empty stdout.")
    if len(lines) == 1:
        parsed = json.loads(lines[0])
        if not isinstance(parsed, dict):
            raise TypeError(f"agy CLI returned non-object JSON ({type(parsed).__name__}).")
        if parsed.get("event") == "result" and isinstance(parsed.get("result"), dict):
            return parsed["result"], ""
        return parsed, ""

    init_model = ""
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
        elif ev_type == "result" and isinstance(ev.get("result"), dict):
            result_envelope = ev["result"]

    if result_envelope is None:
        raise ValueError("agy CLI stream-json output did not contain a terminal result event.")
    return result_envelope, init_model


def _terminate_proc(proc: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=2,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and proc.poll() is None:
            time.sleep(0.05)
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


class AgyCliAuthorBackend(BaseAuthorBackend):
    """Antigravity CLI (`agy`) authoring backend with sandbox and quota enforcement."""

    def __init__(
        self,
        *,
        cli_path: str = "/usr/local/bin/agy",
        model: str = DEFAULT_AGY_MODEL,
        min_quota_5h: float = 0.60,
        min_quota_weekly: float = 0.30,
        use_g1_credits: bool = False,
        sandbox: bool = True,
        extra_args: Sequence[str] = (),
        environ: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__("agy_cli")
        self.cli_path = (cli_path or "/usr/local/bin/agy").strip()
        self.model = (model or DEFAULT_AGY_MODEL).strip()
        self.min_quota_5h = float(min_quota_5h)
        self.min_quota_weekly = float(min_quota_weekly)
        self.use_g1_credits = bool(use_g1_credits)
        self.sandbox = bool(sandbox)
        self.extra_args = tuple(extra_args)
        self._environ = os.environ if environ is None else environ

    def _resolve_cli(self) -> str:
        return shutil.which(self.cli_path) or self.cli_path

    def check_credits(self, *, force: bool = False) -> CreditCheckResult:
        del force
        if self.use_g1_credits:
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="use_g1_credits must be false",
                reason="use_g1_credits=True is disallowed for autonomous Part 2 campaigns.",
            )

        cli_exe = self._resolve_cli()
        child_env = _build_agy_env(self._environ)
        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        with tempfile.TemporaryDirectory(prefix="agy_usage_") as cwd_dir:
            try:
                proc = subprocess.Popen(
                    [cli_exe, "usage", "--json"],
                    cwd=cwd_dir,
                    env=child_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    encoding="utf-8",
                    errors="replace",
                    **popen_kwargs,
                )
            except OSError as exc:
                return CreditCheckResult(
                    backend=self.name,
                    ok=False,
                    summary="CLI launch error",
                    reason=redact_secrets(f"Failed to launch agy CLI for usage check: {exc}"),
                )
            try:
                stdout_text, stderr_text = proc.communicate(timeout=30.0)
            except subprocess.TimeoutExpired:
                _terminate_proc(proc)
                return CreditCheckResult(
                    backend=self.name,
                    ok=False,
                    summary="usage check timed out",
                    reason="agy usage --json timed out after 30s.",
                )

        if proc.returncode != 0:
            detail = stderr_text.strip() or stdout_text.strip() or f"exit code {proc.returncode}"
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="usage check failed",
                reason=redact_secrets(f"agy usage --json failed (rc={proc.returncode}): {detail}"),
            )

        try:
            data = json.loads(stdout_text.strip())
            if not isinstance(data, dict):
                raise ValueError("expected JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="invalid usage JSON",
                reason=redact_secrets(f"agy usage --json returned malformed JSON: {exc}"),
            )

        status_val = str(data.get("status") or "").strip().lower()
        error_field = data.get("error")
        if (status_val and status_val not in ("success", "ok")) or error_field:
            err_msg = str(error_field or f"status={data.get('status')}")
            return CreditCheckResult(
                backend=self.name,
                ok=False,
                summary="usage error",
                reason=redact_secrets(f"agy usage error: {err_msg}"),
            )

        cmd_blk = data.get("command") if isinstance(data.get("command"), dict) else {}
        cmd_data = cmd_blk.get("data") if isinstance(cmd_blk.get("data"), dict) else {}
        raw_groups = cmd_data.get("groups")
        groups = [g for g in raw_groups if isinstance(g, dict)] if isinstance(raw_groups, list) else []

        if not groups:
            return CreditCheckResult(
                backend=self.name,
                ok=True,
                summary="no subscription quota groups reported",
                details=f"useG1Credits={str(self.use_g1_credits).lower()}",
            )

        matched_groups = _select_agy_quota_groups(groups, self.model)
        matched_names = {str(g.get("name") or "") for g in matched_groups}
        detail_lines: list[str] = []
        summary_bits: list[str] = []
        failures: list[str] = []
        retry_after = ""
        min_5h_seen: float | None = None
        min_weekly_seen: float | None = None

        for grp in groups:
            gname = str(grp.get("name") or "Unknown").strip()
            is_active = gname in matched_names
            buckets = grp.get("buckets") if isinstance(grp.get("buckets"), list) else []
            bucket_strs: list[str] = []
            for bucket in buckets:
                if not isinstance(bucket, dict):
                    continue
                bid = str(bucket.get("id") or "").strip()
                window = str(bucket.get("window") or "").strip().lower()
                if not window:
                    if bid.endswith("-5h"):
                        window = "5h"
                    elif bid.endswith("-weekly"):
                        window = "weekly"
                try:
                    rem = float(bucket.get("remaining_fraction"))  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    continue
                if not math.isfinite(rem):
                    continue
                rt = str(bucket.get("reset_time") or "").strip()
                if rt.startswith("1970-01-01"):
                    rt = ""

                floor = 0.0
                if window == "5h":
                    floor = self.min_quota_5h
                    if is_active:
                        min_5h_seen = rem if min_5h_seen is None else min(min_5h_seen, rem)
                elif window == "weekly":
                    floor = self.min_quota_weekly
                    if is_active:
                        min_weekly_seen = rem if min_weekly_seen is None else min(min_weekly_seen, rem)

                pct_str = f"{rem * 100:.1f}%"
                bit = f"{window or bid}: {pct_str}"
                if is_active and floor > 0.0:
                    bit += f" (min {floor * 100:.0f}%)"
                bucket_strs.append(bit)

                if is_active:
                    summary_bits.append(f"{window or bid} {rem * 100:.0f}%")
                    if rem <= 0.0:
                        msg = f"{gname} {window or bid} quota exhausted (0%)"
                        failures.append(msg)
                        if rt and not retry_after:
                            retry_after = rt
                    elif floor > 0.0 and rem < floor:
                        msg = (
                            f"{gname} {window or bid} remaining {pct_str} is below configured "
                            f"floor {floor * 100:.0f}%"
                        )
                        failures.append(msg)
                        if rt and not retry_after:
                            retry_after = rt

            prefix = "* " if is_active else "  "
            detail_lines.append(f"{prefix}{gname}: " + (", ".join(bucket_strs) or "no buckets"))

        detail_lines.append(f"  useG1Credits: {str(self.use_g1_credits).lower()}")
        active_label = ", ".join(sorted(matched_names)) or "agy"
        summary = f"{active_label}: {', '.join(summary_bits)}" if summary_bits else active_label

        return CreditCheckResult(
            backend=self.name,
            ok=not bool(failures),
            summary=summary,
            reason="; ".join(failures),
            retry_after_utc=retry_after,
            details="\n".join(detail_lines),
            quota_5h=min_5h_seen,
            quota_weekly=min_weekly_seen,
        )

    def build_command(self, workspace_dir: Path, *, settings_path: Path | None = None) -> list[str]:
        cmd = [
            self._resolve_cli(),
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
        ]
        if self.sandbox:
            cmd.append("--sandbox")
        if self.model and "--model" not in self.extra_args:
            cmd.extend(["--model", self.model])
        cmd.extend(["--add-dir", str(workspace_dir)])
        if settings_path is not None and "--settings" not in self.extra_args:
            cmd.extend(["--settings", str(settings_path)])
        cmd.extend(self.extra_args)
        return cmd

    def generate_round(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        workspace_dir: Path,
        timeout_s: float = 300.0,
        preempt_event: threading.Event | None = None,
    ) -> AuthorTurnResult:
        started = time.monotonic()
        if preempt_event is not None and preempt_event.is_set():
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                error="Preempted before agy CLI invocation.",
                preempted=True,
            )
        if self.use_g1_credits:
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                error="use_g1_credits=True is disallowed for Part 2 campaigns.",
            )

        child_env = _build_agy_env(self._environ)
        prompt_text = f"{system_prompt}\n\n{user_prompt}"
        ndjson_payload = (
            json.dumps({"event": "user", "message": {"content": prompt_text}}, ensure_ascii=False)
            + "\n"
        )
        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        with (
            tempfile.TemporaryDirectory(prefix="agy_cwd_") as cwd_dir,
            tempfile.TemporaryDirectory(prefix="agy_cfg_") as cfg_dir,
        ):
            settings_path = Path(cfg_dir) / "settings.json"
            settings_payload = dict(_AGY_AUTHOR_SETTINGS)
            settings_payload["useG1Credits"] = False
            settings_path.write_text(json.dumps(settings_payload), encoding="utf-8")

            prompt_path = Path(cfg_dir) / "prompt.jsonl"
            prompt_path.write_bytes(ndjson_payload.encode("utf-8", errors="replace"))
            cmd = self.build_command(workspace_dir, settings_path=settings_path)

            stdout_path = Path(cfg_dir) / "stdout.txt"
            stderr_path = Path(cfg_dir) / "stderr.txt"
            try:
                with (
                    prompt_path.open("rb") as stdin_fh,
                    stdout_path.open("wb") as out_fh,
                    stderr_path.open("wb") as err_fh,
                ):
                    proc = subprocess.Popen(
                        cmd,
                        cwd=cwd_dir,
                        env=child_env,
                        stdin=stdin_fh,
                        stdout=out_fh,
                        stderr=err_fh,
                        **popen_kwargs,
                    )
                    deadline = started + max(5.0, float(timeout_s))
                    while proc.poll() is None:
                        if preempt_event is not None and preempt_event.is_set():
                            _terminate_proc(proc)  # type: ignore[arg-type]
                            return AuthorTurnResult(
                                ok=False,
                                backend=self.name,
                                model=self.model,
                                elapsed_s=time.monotonic() - started,
                                error="agy CLI preempted.",
                                preempted=True,
                            )
                        if time.monotonic() >= deadline:
                            _terminate_proc(proc)  # type: ignore[arg-type]
                            return AuthorTurnResult(
                                ok=False,
                                backend=self.name,
                                model=self.model,
                                elapsed_s=time.monotonic() - started,
                                error=f"agy CLI timed out after {timeout_s:.1f}s.",
                            )
                        time.sleep(0.1)
            except OSError as exc:
                return AuthorTurnResult(
                    ok=False,
                    backend=self.name,
                    model=self.model,
                    elapsed_s=time.monotonic() - started,
                    error=redact_secrets(f"Failed to launch agy CLI: {exc}"),
                )

            stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace")
            stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")

        elapsed_s = time.monotonic() - started
        if proc.returncode != 0:
            err_detail = stderr_text.strip() or stdout_text.strip() or f"exit code {proc.returncode}"
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                elapsed_s=elapsed_s,
                error=redact_secrets(f"agy CLI failed (rc={proc.returncode}): {err_detail}"),
            )

        try:
            data, init_model = _parse_agy_output(stdout_text.strip())
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                elapsed_s=elapsed_s,
                error=redact_secrets(f"agy CLI output error: {exc}"),
            )

        status_val = str(data.get("status") or "").strip().lower()
        error_field = data.get("error")
        if (status_val and status_val not in ("success", "ok")) or error_field:
            err_msg = str(error_field or f"status={data.get('status')}")
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=self.model,
                elapsed_s=elapsed_s,
                error=redact_secrets(f"agy CLI error: {err_msg}"),
            )

        raw_resp = (
            data.get("response")
            or data.get("result")
            or data.get("text")
            or data.get("content")
            or ""
        )
        raw_text = raw_resp.strip() if isinstance(raw_resp, str) else ""
        if not raw_text:
            return AuthorTurnResult(
                ok=False,
                backend=self.name,
                model=init_model or self.model,
                elapsed_s=elapsed_s,
                error="agy CLI returned an empty response.",
            )

        usage_raw = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        raw_in = int(usage_raw.get("input_tokens") or usage_raw.get("prompt_tokens") or 0)
        cached = int(usage_raw.get("cache_read_tokens") or usage_raw.get("cached_tokens") or 0)
        prompt_tokens = raw_in + cached if "cache_read_tokens" in usage_raw else raw_in
        completion_tokens = int(usage_raw.get("output_tokens") or usage_raw.get("completion_tokens") or 0)
        reasoning_tokens = int(usage_raw.get("thinking_tokens") or usage_raw.get("reasoning_tokens") or 0)
        total_tokens = int(usage_raw.get("total_tokens") or (prompt_tokens + completion_tokens))
        resolved_model = str(data.get("model") or init_model or self.model).strip() or self.model

        return AuthorTurnResult(
            ok=True,
            backend=self.name,
            model=resolved_model,
            raw_text=raw_text,
            proposed_files=parse_proposed_files(raw_text),
            prompt_tokens=prompt_tokens,
            cache_hit_tokens=cached,
            completion_tokens=completion_tokens,
            reasoning_tokens=reasoning_tokens,
            total_tokens=total_tokens,
            estimated_usd=0.0,
            elapsed_s=elapsed_s,
        )


def create_author_backend(
    config: FuzzerConfig,
    *,
    backend_override: str = "",
    environ: Mapping[str, str] | None = None,
) -> BaseAuthorBackend:
    """Create the configured Part 2 LLM author backend."""
    kind = (backend_override or config.llm_backend or "deepseek_api").strip().lower()
    if kind in ("deepseek_api", "openai_compat"):
        return OpenAICompatAuthorBackend(
            kind=kind,
            api_url=config.llm_api_url,
            model=config.llm_model,
            api_key_env=config.llm_api_key_env,
            min_balance=config.llm_min_balance,
            environ=environ,
        )
    if kind == "agy_cli":
        return AgyCliAuthorBackend(
            cli_path=config.llm_agy_cli_path,
            model=config.llm_model or DEFAULT_AGY_MODEL,
            min_quota_5h=config.llm_min_quota_5h,
            min_quota_weekly=config.llm_min_quota_weekly,
            use_g1_credits=config.llm_use_g1_credits,
            environ=environ,
        )
    raise ValueError(f"Unsupported llm_backend: {kind!r}")


__all__ = [
    "AGY_ENV_ALLOWLIST",
    "AgyCliAuthorBackend",
    "AuthorTurnResult",
    "BaseAuthorBackend",
    "CreditCheckResult",
    "DEFAULT_AGY_MODEL",
    "DEFAULT_DEEPSEEK_API_URL",
    "DEFAULT_DEEPSEEK_MODEL",
    "OpenAICompatAuthorBackend",
    "create_author_backend",
    "estimate_usd_cost",
    "parse_proposed_files",
]
