"""Co-location watcher that polls bitcoin-audit-worker and manages cooperative preemption."""

from __future__ import annotations

import datetime
import http.client
import inspect
import json
import logging
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.message import Message
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, load_auth_token, validate_service_url
from bitcoin_fuzz_lab.process_guard import redact_secrets

logger = logging.getLogger("bitcoin_fuzz_lab.watcher")

MAX_HEALTH_RESPONSE_BYTES = 262_144
DEFAULT_HEALTH_TIMEOUT_S = 10.0


@dataclass(frozen=True, slots=True)
class AuditWorkerStatus:
    """Snapshot of the companion bitcoin-audit-worker availability and busy state."""

    configured: bool
    reachable: bool
    busy: bool
    reason: str
    active_job_id: str
    queued_jobs: int
    dynamic_state: str
    last_checked_at: str
    last_error: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Bearer tokens are never forwarded cross-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirect refused ({msg})",
            headers,
            fp,
        )


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def is_worker_busy(health_payload: Mapping[str, Any]) -> tuple[bool, str]:
    """Return (busy, reason) from a bitcoin-audit-worker /v1/health JSON payload."""
    if not isinstance(health_payload, Mapping):
        return False, ""
    dyn = health_payload.get("dynamic")
    if not isinstance(dyn, Mapping):
        return False, ""

    active_job_id = str(dyn.get("active_job_id") or "").strip()
    queued_jobs = _safe_int(dyn.get("queued_jobs"))
    dynamic_state = str(dyn.get("state") or "").strip().lower()

    reasons: list[str] = []
    if active_job_id:
        reasons.append(f"active_job:{active_job_id}")
    if queued_jobs > 0:
        reasons.append(f"queued_jobs:{queued_jobs}")
    if dynamic_state == "warming":
        reasons.append("state:warming")

    if reasons:
        return True, ",".join(reasons)
    return False, ""


class AuditWorkerWatcher:
    """Background poller that sets pause_event when bitcoin-audit-worker is busy or warming."""

    def __init__(
        self,
        config: FuzzerConfig,
        *,
        pause_event: threading.Event | None = None,
        http_get_fn: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config
        raw_url = (config.audit_worker_url or "").strip()
        self._base_url = (
            validate_service_url(raw_url, allow_local_http=True) if raw_url else ""
        )
        self.pause_event = pause_event if pause_event is not None else threading.Event()
        self._http_get_fn = http_get_fn
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._status = AuditWorkerStatus(
            configured=bool(self._base_url),
            reachable=False,
            busy=False,
            reason="",
            active_job_id="",
            queued_jobs=0,
            dynamic_state="",
            last_checked_at="",
            last_error="",
        )

    def _call_custom_http_get(
        self, url: str, headers: dict[str, str], timeout_s: float
    ) -> Any:
        if self._http_get_fn is None:
            raise RuntimeError("HTTP get callable is not configured")
        try:
            sig = inspect.signature(self._http_get_fn)
            params = sig.parameters
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            positional = [
                p
                for p in params.values()
                if p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            has_var_pos = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
            )
            if has_var_kw or ("headers" in params and "timeout" in params):
                return self._http_get_fn(url, headers=headers, timeout=timeout_s)
            if has_var_pos or len(positional) >= 3:
                return self._http_get_fn(url, headers, timeout_s)
            if len(positional) == 2:
                return self._http_get_fn(url, headers)
            return self._http_get_fn(url)
        except (ValueError, TypeError):
            return self._http_get_fn(url, headers=headers, timeout=timeout_s)

    def _default_http_get(
        self, url: str, headers: dict[str, str], timeout_s: float
    ) -> tuple[int, bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() == "https":
            opener = urllib.request.build_opener(
                _NoRedirectHandler(),
                urllib.request.HTTPSHandler(context=ssl.create_default_context()),
            )
        else:
            opener = urllib.request.build_opener(_NoRedirectHandler())

        req = urllib.request.Request(url, method="GET", headers=headers)
        with opener.open(req, timeout=timeout_s) as resp:
            status_code = getattr(resp, "status", 200)
            body = resp.read(MAX_HEALTH_RESPONSE_BYTES + 1)
            if len(body) > MAX_HEALTH_RESPONSE_BYTES:
                raise RuntimeError("audit-worker health response exceeded size limit")
            return int(status_code), body

    def _fetch_health_payload(self, url: str, token: str) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        timeout_s = min(DEFAULT_HEALTH_TIMEOUT_S, max(1.0, float(self.config.audit_worker_poll_s)))

        if self._http_get_fn is not None:
            result = self._call_custom_http_get(url, headers, timeout_s)
        else:
            result = self._default_http_get(url, headers, timeout_s)

        if isinstance(result, Mapping):
            return dict(result)

        if isinstance(result, tuple) and len(result) == 2:
            status_code, raw_body = result
            code = int(status_code)
            if code >= 400:
                raise urllib.error.HTTPError(
                    url, code, f"HTTP {code}", Message(), None
                )
            if isinstance(raw_body, Mapping):
                return dict(raw_body)
            if isinstance(raw_body, bytes):
                text = raw_body.decode("utf-8")
            elif isinstance(raw_body, str):
                text = raw_body
            else:
                raise ValueError(f"Unsupported response body type: {type(raw_body).__name__}")
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError(f"Expected JSON object, got {type(parsed).__name__}")
            return parsed

        raise ValueError(f"Unsupported http_get_fn return value: {type(result).__name__}")

    def poll_once(self) -> AuditWorkerStatus:
        """Poll audit-worker /v1/health once, updating pause_event and returning status."""
        checked_at = _utc_now_iso()
        if not self._base_url:
            self.pause_event.clear()
            status = AuditWorkerStatus(
                configured=False,
                reachable=False,
                busy=False,
                reason="",
                active_job_id="",
                queued_jobs=0,
                dynamic_state="",
                last_checked_at=checked_at,
                last_error="",
            )
            with self._lock:
                self._status = status
            return status

        token = load_auth_token(
            token_file=self.config.audit_worker_token_file,
            env_var=self.config.audit_worker_token_env,
        )
        health_url = f"{self._base_url}/v1/health"

        try:
            payload = self._fetch_health_payload(health_url, token)
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            err_msg = redact_secrets(f"HTTP {exc.code}: {exc.reason}", (token,))
            logger.warning("Audit worker health check failed (fail-open): %s", err_msg)
            self.pause_event.clear()
            status = AuditWorkerStatus(
                configured=True,
                reachable=False,
                busy=False,
                reason="",
                active_job_id="",
                queued_jobs=0,
                dynamic_state="",
                last_checked_at=checked_at,
                last_error=err_msg,
            )
            with self._lock:
                self._status = status
            return status
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            RuntimeError,
        ) as exc:
            err_msg = redact_secrets(str(exc), (token,))
            logger.warning("Audit worker unreachable or invalid response (fail-open): %s", err_msg)
            self.pause_event.clear()
            status = AuditWorkerStatus(
                configured=True,
                reachable=False,
                busy=False,
                reason="",
                active_job_id="",
                queued_jobs=0,
                dynamic_state="",
                last_checked_at=checked_at,
                last_error=err_msg,
            )
            with self._lock:
                self._status = status
            return status

        busy, reason = is_worker_busy(payload)
        dyn = payload.get("dynamic")
        active_job_id = ""
        queued_jobs = 0
        dynamic_state = ""
        if isinstance(dyn, Mapping):
            active_job_id = str(dyn.get("active_job_id") or "").strip()
            queued_jobs = _safe_int(dyn.get("queued_jobs"))
            dynamic_state = str(dyn.get("state") or "").strip()

        if busy:
            self.pause_event.set()
        else:
            self.pause_event.clear()

        status = AuditWorkerStatus(
            configured=True,
            reachable=True,
            busy=busy,
            reason=reason,
            active_job_id=active_job_id,
            queued_jobs=queued_jobs,
            dynamic_state=dynamic_state,
            last_checked_at=checked_at,
            last_error="",
        )
        with self._lock:
            self._status = status
        return status

    def status(self) -> AuditWorkerStatus:
        """Return the latest AuditWorkerStatus snapshot."""
        with self._lock:
            return self._status

    def _run_loop(self) -> None:
        poll_s = max(1.0, float(self.config.audit_worker_poll_s))
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # pragma: no cover - defensive guard
                logger.warning("Unexpected watcher loop error (fail-open): %s", exc)
                self.pause_event.clear()
            if self._stop_event.wait(timeout=poll_s):
                break

    def start(self) -> None:
        """Start the background watcher thread (idempotent)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="audit-worker-watcher",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_s: float = 5.0) -> None:
        """Stop the background watcher thread cleanly."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.1, float(timeout_s)))
        with self._lock:
            if self._thread is thread:
                self._thread = None
