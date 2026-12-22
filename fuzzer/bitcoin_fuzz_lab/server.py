"""Threaded HTTP JSON API and status dashboard server for bitcoin-fuzz-lab."""

from __future__ import annotations

import hmac
import html
import ipaddress
import json
import logging
import mimetypes
import signal
import socket
import threading
import time
import urllib.parse
import uuid
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab import __version__
from bitcoin_fuzz_lab.config import FuzzerConfig, load_auth_token, validate_target_name
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.dashboard_html import render_dashboard
from bitcoin_fuzz_lab.llm_author.campaign import CampaignManager
from bitcoin_fuzz_lab.process_guard import redact_secrets
from bitcoin_fuzz_lab.scheduler import CLEAR_CACHE_FLAGS, FuzzLabScheduler

MAX_REQUEST_BYTES = 65_536
_ALLOWED_BACKENDS = frozenset({"", "deepseek_api", "openai_compat", "agy_cli"})

logger = logging.getLogger("bitcoin_fuzz_lab.server")


def normalize_ip(raw_ip: str) -> str:
    """Normalize IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 -> 127.0.0.1)."""
    text = (raw_ip or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _redact_all(text: str, token: str) -> str:
    out = redact_secrets(text or "")
    if token and len(token) >= 4:
        out = out.replace(token, "[REDACTED]")
    return out


class FuzzLabHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server holding scheduler, crash vault, and campaign manager."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        config: FuzzerConfig,
        scheduler: FuzzLabScheduler,
        crash_vault: CrashVault | None = None,
        campaign_manager: CampaignManager | None = None,
    ) -> None:
        self.config = config
        self.scheduler = scheduler
        self.crash_vault = crash_vault or scheduler.crash_vault
        self.campaign_manager = campaign_manager or scheduler.campaign_manager
        self.trusted_proxy_ips = self._build_trusted_ips(config.gateway_ip)
        self._campaign_threads_lock = threading.Lock()
        self._campaign_threads: list[threading.Thread] = []
        super().__init__(server_address, RequestHandlerClass)

    @staticmethod
    def _build_trusted_ips(gateway_ip: str) -> frozenset[str]:
        # Never trust loopback addresses (127.0.0.0/8, ::1) for proxy auth bypass: untrusted
        # fuzz targets running inside the container could otherwise download private crash
        # artifacts over loopback without a Bearer token. Only a non-loopback reverse-proxy
        # gateway IP (e.g. STARTOS_GATEWAY_IP) is trusted for read-only proxy access.
        ips: set[str] = set()
        norm_gw = normalize_ip(gateway_ip)
        if norm_gw:
            try:
                if not ipaddress.ip_address(norm_gw).is_loopback:
                    ips.add(norm_gw)
            except ValueError:
                pass
        return frozenset(ips)

    def current_auth_token(self) -> str:
        return load_auth_token(
            token_file=self.config.api_token_file,
            env_var=self.config.api_token_env,
        )


class FuzzLabRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for dashboard, coverage, crash vault, and control API."""

    server: FuzzLabHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = format % args if args else format
        token = self.server.current_auth_token()
        logger.info("%s - %s", self.address_string(), _redact_all(msg, token))

    def _drain_and_half_close(self, unread_hint: int = 0) -> None:
        self.close_connection = True
        try:
            self.wfile.flush()
        except OSError:
            pass
        try:
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

        max_drain = 4_194_304
        target = min(unread_hint, max_drain) if unread_hint > 0 else max_drain
        prev_timeout: float | None = None
        timeout_changed = False
        try:
            prev_timeout = self.connection.gettimeout()
            self.connection.settimeout(0.1)
            timeout_changed = True
            deadline = time.monotonic() + 0.3
            drained = 0
            while drained < target and time.monotonic() < deadline:
                chunk = self.connection.recv(min(65_536, target - drained))
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        finally:
            if timeout_changed:
                try:
                    self.connection.settimeout(prev_timeout)
                except OSError:
                    pass

    def _send_raw(
        self,
        status_code: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        if status_code >= 400 and isinstance(payload, dict) and isinstance(payload.get("error"), str):
            token = self.server.current_auth_token()
            payload = dict(payload)
            payload["error"] = _redact_all(payload["error"], token)
        body = (json.dumps(payload) + "\n").encode("utf-8")
        self._send_raw(status_code, "application/json; charset=utf-8", body)

        if status_code == 413 or (
            status_code >= 400 and not getattr(self, "_body_consumed", False)
        ):
            raw_len = self.headers.get("Content-Length")
            hint = 0
            if raw_len is not None:
                try:
                    parsed = int(raw_len.strip())
                    if parsed > 0:
                        hint = parsed
                except ValueError:
                    pass
            if status_code == 413 or hint > 0:
                self._drain_and_half_close(unread_hint=hint)

    def _has_valid_bearer(self) -> bool:
        expected = self.server.current_auth_token()
        if not expected:
            return False
        auth_header = (self.headers.get("Authorization") or "").strip()
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        provided = parts[1].strip()
        if not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

    def _is_authorized(self) -> bool:
        """Read-only authorization: allows trusted proxy IPs in proxy mode or valid Bearer token."""
        mode = (self.server.config.auth_mode or "").strip().lower()
        client_ip = normalize_ip(self.client_address[0] if self.client_address else "")

        if mode == "proxy":
            if client_ip in self.server.trusted_proxy_ips:
                return True
        elif mode != "bearer":
            return False

        return self._has_valid_bearer()

    def _is_write_authorized(self) -> bool:
        """Mutating POST endpoints always require a valid Bearer token (Web UI is strictly read-only)."""
        mode = (self.server.config.auth_mode or "").strip().lower()
        if mode not in ("proxy", "bearer"):
            return False
        return self._has_valid_bearer()

    def _check_auth(self) -> bool:
        if not self._is_authorized():
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _check_write_auth(self) -> bool:
        if not self._is_write_authorized():
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _read_bounded_body(
        self,
        *,
        allow_empty: bool = False,
        max_bytes: int = MAX_REQUEST_BYTES,
    ) -> tuple[bytes | None, int | None, dict[str, Any] | None]:
        self._body_consumed = False
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            if allow_empty:
                self._body_consumed = True
                return b"", None, None
            return None, 400, {"error": "Missing Content-Length header"}
        try:
            content_length = int(raw_len.strip())
        except ValueError:
            return None, 400, {"error": "Invalid Content-Length header"}
        if content_length < 0:
            return None, 400, {"error": "Invalid Content-Length header"}
        if content_length > max_bytes:
            return None, 413, {"error": f"Request body exceeds {max_bytes} byte limit"}
        if content_length == 0:
            self._body_consumed = True
            return b"", None, None

        raw = self.rfile.read(min(content_length, max_bytes + 1))
        if len(raw) > max_bytes:
            return None, 413, {"error": f"Request body exceeds {max_bytes} byte limit"}
        self._body_consumed = True
        return raw, None, None

    def do_GET(self) -> None:  # noqa: N802
        path_only, _, query_str = self.path.partition("?")
        if path_only == "/":
            self._handle_dashboard()
            return
        if path_only == "/v1/health":
            self._handle_health()
            return
        if path_only == "/v1/status":
            self._handle_status()
            return
        if path_only == "/coverage" or path_only.startswith("/coverage/"):
            self._handle_coverage(path_only)
            return

        # Protected endpoints
        if not self._check_auth():
            return

        if path_only == "/v1/crashes":
            self._handle_list_crashes()
            return
        if path_only.startswith("/v1/crashes/"):
            rest = path_only[len("/v1/crashes/") :]
            if "/artifact/" in rest:
                crash_id, _, filename = rest.partition("/artifact/")
                if crash_id and filename and "/" not in filename:
                    self._handle_crash_artifact(
                        urllib.parse.unquote(crash_id),
                        urllib.parse.unquote(filename),
                    )
                    return
            elif rest and "/" not in rest:
                self._handle_get_crash(urllib.parse.unquote(rest))
                return
        if path_only == "/v1/campaign/status":
            self._send_json(200, self.server.campaign_manager.status())
            return
        if path_only == "/v1/credits":
            self._handle_get_credits(query_str)
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_write_auth():
            return
        path_only = self.path.split("?", 1)[0]
        if path_only == "/v1/override":
            self._handle_post_override()
            return
        if path_only == "/v1/campaign/run":
            self._handle_post_campaign_run()
            return
        if path_only == "/v1/cache/clear":
            self._handle_post_cache_clear()
            return
        self._send_json(404, {"error": "not found"})

    def _handle_dashboard(self) -> None:
        authorized = self._is_authorized()
        status_payload = self.server.scheduler.status()
        crashes = self.server.crash_vault.list_crashes() if authorized else ()
        html_doc = render_dashboard(status_payload, crashes, authorized=authorized)
        self._send_raw(200, "text/html; charset=utf-8", html_doc.encode("utf-8"))

    def _handle_health(self) -> None:
        st = self.server.scheduler.status()
        payload = {
            "status": st.get("status", "ok"),
            "ready": bool(st.get("ready")),
            "version": __version__,
            "paused_for_audit_worker": bool(st.get("paused_for_audit_worker")),
            "target_sha": st.get("target_sha", ""),
            "engines": st.get("engines", {}),
            "crashes_count": int(st.get("crashes_count") or 0),
        }
        self._send_json(200, payload)

    def _handle_status(self) -> None:
        self._send_json(200, self.server.scheduler.status())

    def _handle_coverage(self, path_only: str) -> None:
        cov_root = Path(self.server.config.coverage_dir)
        if not cov_root.exists():
            self._send_json(404, {"error": "coverage report not found"})
            return
        if cov_root.is_symlink():
            self._send_json(403, {"error": "forbidden"})
            return

        rel_raw = path_only[len("/coverage") :].lstrip("/")
        rel_decoded = urllib.parse.unquote(rel_raw)
        if "\x00" in rel_decoded or "\\" in rel_decoded or rel_decoded.startswith("/"):
            self._send_json(400, {"error": "invalid coverage path"})
            return

        parts = [p for p in rel_decoded.split("/") if p != ""]
        for part in parts:
            if part in (".", ".."):
                self._send_json(403, {"error": "path traversal rejected"})
                return

        resolved_root = cov_root.resolve()
        candidate = cov_root.joinpath(*parts) if parts else cov_root

        # Walk existing components to reject symlinks before resolving
        cur = cov_root
        for part in parts:
            cur = cur / part
            if cur.is_symlink():
                self._send_json(403, {"error": "symlink rejected"})
                return

        try:
            resolved_cand = candidate.resolve()
        except OSError:
            self._send_json(404, {"error": "coverage report not found"})
            return

        if resolved_cand != resolved_root and not resolved_cand.is_relative_to(resolved_root):
            self._send_json(403, {"error": "path traversal rejected"})
            return

        if resolved_cand.is_dir():
            idx = resolved_cand / "index.html"
            if idx.is_file() and not idx.is_symlink() and idx.resolve().is_relative_to(resolved_root):
                resolved_cand = idx.resolve()
            else:
                entries = [
                    f'<li><a href="{html.escape(p.name, quote=True)}">{html.escape(p.name)}</a></li>'
                    for p in sorted(resolved_cand.iterdir(), key=lambda x: x.name)
                    if not p.is_symlink()
                ]
                listing = (
                    "<!DOCTYPE html><html><body><h1>Coverage Reports</h1><ul>"
                    + "".join(entries)
                    + "</ul></body></html>"
                )
                self._send_raw(200, "text/html; charset=utf-8", listing.encode("utf-8"))
                return

        if not resolved_cand.is_file():
            self._send_json(404, {"error": "coverage file not found"})
            return

        mime_type, _ = mimetypes.guess_type(str(resolved_cand))
        if resolved_cand.suffix.lower() in (".html", ".htm"):
            ctype = "text/html; charset=utf-8"
        elif resolved_cand.suffix.lower() == ".json":
            ctype = "application/json; charset=utf-8"
        elif mime_type:
            ctype = mime_type
        else:
            ctype = "application/octet-stream"

        self._send_raw(200, ctype, resolved_cand.read_bytes())

    def _handle_list_crashes(self) -> None:
        records = [asdict(r) for r in self.server.crash_vault.list_crashes()]
        self._send_json(200, {"crashes": records, "count": len(records)})

    def _handle_get_crash(self, crash_id: str) -> None:
        try:
            safe_id = validate_target_name(crash_id)
        except ValueError:
            self._send_json(400, {"error": "invalid crash_id"})
            return
        detail = self.server.crash_vault.get_crash(safe_id)
        if detail is None:
            self._send_json(404, {"error": "crash not found"})
            return
        self._send_json(200, detail)

    def _handle_crash_artifact(self, crash_id: str, filename: str) -> None:
        try:
            safe_id = validate_target_name(crash_id)
        except ValueError:
            self._send_json(400, {"error": "invalid crash_id"})
            return
        art_path = self.server.crash_vault.get_artifact_path(safe_id, filename)
        if art_path is None:
            self._send_json(404, {"error": "artifact not found"})
            return
        ctype = "text/plain; charset=utf-8" if filename.endswith(".txt") else "application/octet-stream"
        self._send_raw(
            200,
            ctype,
            art_path.read_bytes(),
            extra_headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    def _handle_get_credits(self, query_str: str) -> None:
        params = urllib.parse.parse_qs(query_str)
        backend_name = (params.get("backend", [""])[0] or "").strip().lower()
        if backend_name not in _ALLOWED_BACKENDS:
            self._send_json(400, {"error": f"Unsupported backend: {backend_name!r}"})
            return
        try:
            res = self.server.campaign_manager.check_credits(backend_name=backend_name, force=True)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, res.to_dict())

    def _handle_post_override(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=False)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return
        try:
            body = json.loads((raw or b"").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Malformed JSON body"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "Request JSON must be an object"})
            return

        action = body.get("action")
        if not isinstance(action, str) or action not in ("start", "cancel"):
            self._send_json(400, {"error": "action must be 'start' or 'cancel'"})
            return

        if action == "cancel":
            ov = self.server.scheduler.cancel_override()
            self._send_json(200, {"ok": True, "action": "cancel", "override": ov})
            return

        ref_type = body.get("ref_type")
        ref = body.get("ref")
        duration_s = body.get("duration_s", 3600)
        if not isinstance(ref_type, str) or not isinstance(ref, str):
            self._send_json(400, {"error": "ref_type and ref must be strings"})
            return
        if isinstance(duration_s, bool) or not isinstance(duration_s, int):
            self._send_json(400, {"error": "duration_s must be an integer"})
            return

        try:
            ov = self.server.scheduler.start_override(
                ref_type=ref_type,
                ref=ref,
                duration_s=duration_s,
            )
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        self._send_json(202, {"ok": True, "action": "start", "override": ov})

    def _handle_post_campaign_run(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        body: dict[str, Any] = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(parsed, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return
            body = parsed

        if not self.server.config.llm_enabled:
            self._send_json(403, {"error": "Part 2 LLM authoring is disabled (llm_enabled=false)"})
            return

        raw_subsystem = body.get("subsystem", "")
        if not isinstance(raw_subsystem, str):
            self._send_json(400, {"error": "subsystem must be a string"})
            return
        subsystem = raw_subsystem.strip() or "cluster_mempool"
        try:
            subsystem = validate_target_name(subsystem)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        raw_backend = body.get("backend", "")
        if not isinstance(raw_backend, str):
            self._send_json(400, {"error": "backend must be a string"})
            return
        backend_name = raw_backend.strip().lower()
        if backend_name not in _ALLOWED_BACKENDS:
            self._send_json(400, {"error": f"Unsupported backend: {backend_name!r}"})
            return

        force_flag = body.get("force", False)
        if not isinstance(force_flag, bool):
            self._send_json(400, {"error": "force must be a boolean"})
            return

        if self.server.campaign_manager.is_active():
            self._send_json(409, {"error": "A Part 2 campaign is already active"})
            return

        if self.server.scheduler.pause_event.is_set():
            self._send_json(503, {"error": "audit-worker is busy; Part 2 campaign blocked"})
            return

        eff_backend = backend_name or self.server.config.llm_backend
        credit_res = self.server.campaign_manager.check_credits(
            backend_name=eff_backend,
            force=True,
        )
        if not credit_res.ok:
            self._send_json(
                402,
                {"error": f"Credit/quota check failed: {credit_res.reason or credit_res.summary}"},
            )
            return

        campaign_id = f"camp_{subsystem}_{uuid.uuid4().hex[:10]}"
        wt = getattr(self.server.scheduler, "_current_worktree", None)
        sha = str(self.server.scheduler.status().get("target_sha") or "")
        ref_label = str(self.server.scheduler.status().get("ref_label") or "master")

        def _bg_run() -> None:
            try:
                self.server.campaign_manager.run_campaign(
                    subsystem=subsystem,
                    backend_name=eff_backend,
                    worktree_dir=wt,
                    target_sha=sha,
                    ref_label=ref_label,
                    force=force_flag,
                    campaign_id=campaign_id,
                    preempt_event=self.server.scheduler.pause_event,
                    stop_event=self.server.scheduler._stop_event,
                )
            except Exception as exc:
                logger.exception("Background campaign error: %s", redact_secrets(str(exc)))

        thread = threading.Thread(
            target=_bg_run,
            name=f"campaign-{subsystem}",
            daemon=True,
        )
        with self.server._campaign_threads_lock:
            self.server._campaign_threads = [
                t for t in self.server._campaign_threads if t.is_alive()
            ]
            self.server._campaign_threads.append(thread)
        thread.start()

        self._send_json(
            202,
            {
                "ok": True,
                "status": "started",
                "campaign_id": campaign_id,
                "subsystem": subsystem,
                "backend": eff_backend,
            },
        )

    def _handle_post_cache_clear(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        clear_flags: dict[str, bool] = {key: False for key in CLEAR_CACHE_FLAGS}
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return

            unknown = set(body.keys()) - set(CLEAR_CACHE_FLAGS)
            if unknown:
                self._send_json(
                    400,
                    {"error": f"Unknown cache clear key(s): {', '.join(sorted(unknown))}"},
                )
                return
            for key, val in body.items():
                if not isinstance(val, bool):
                    self._send_json(400, {"error": f"{key!r} must be a boolean"})
                    return
                clear_flags[key] = val

        res = self.server.scheduler.clear_cache(**clear_flags)
        self._send_json(200, res)


def build_server(
    config: FuzzerConfig,
    *,
    scheduler: FuzzLabScheduler | None = None,
    start_scheduler: bool = True,
) -> FuzzLabHTTPServer:
    """Construct FuzzLabHTTPServer and optionally start the scheduler & watcher."""
    sched = scheduler or FuzzLabScheduler(config)
    if start_scheduler:
        sched.start()
    return FuzzLabHTTPServer(
        (config.http_host, config.http_port),
        FuzzLabRequestHandler,
        config=config,
        scheduler=sched,
    )


def serve_until_stopped(
    server: FuzzLabHTTPServer,
    *,
    stop_event: threading.Event | None = None,
    install_signals: bool = True,
) -> None:
    """Serve HTTP requests until stop_event or SIGINT/SIGTERM, then shut down cleanly."""
    signaled = False
    installed_handlers: list[tuple[int, Any]] = []

    if install_signals and threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: object) -> None:
            nonlocal signaled
            signaled = True

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                prev = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
                installed_handlers.append((sig, prev))

    serve_thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.25},
        name="fuzz-lab-http",
        daemon=True,
    )
    serve_thread.start()
    try:
        while serve_thread.is_alive():
            if signaled or (stop_event is not None and stop_event.is_set()):
                break
            time.sleep(0.1)
    finally:
        if hasattr(server, "scheduler") and server.scheduler is not None:
            server.scheduler.stop(timeout_s=5.0)
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=5.0)
        for sig, prev in installed_handlers:
            signal.signal(sig, prev)


__all__ = [
    "FuzzLabHTTPServer",
    "FuzzLabRequestHandler",
    "MAX_REQUEST_BYTES",
    "build_server",
    "normalize_ip",
    "serve_until_stopped",
]
