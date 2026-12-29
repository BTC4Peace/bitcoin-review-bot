"""HTTP JSON API server for the secret-less bitcoin-audit-worker."""

from __future__ import annotations

import argparse
import base64
import binascii
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import signal
import socket
import stat
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from bitcoin_audit_worker import __version__, fuzz_deep_runner, repro_runner
from bitcoin_audit_worker.dynamic_runner import (
    DYNAMIC_SUITES,
    MAX_PATCH_BYTES,
    DynamicConfig,
    DynamicConflictError,
    DynamicDisabledError,
    DynamicJobManager,
)
from bitcoin_audit_worker.git_sync import (
    GitCloneBusyError,
    GitCloneManager,
    GitSyncError,
    apply_patch_index,
    reject_unsafe_patch_text,
    run_git,
    validate_repo_url,
    validate_sha,
)
from bitcoin_audit_worker.log_buffer import WorkerLogRingBuffer
from bitcoin_audit_worker.rag_engine import (
    DEFAULT_EMBEDDER,
    DEFAULT_TRIAGE_MIN_CONFIDENCE,
    RagEngine,
    RagNotReadyError,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer
from bitcoin_audit_worker.version import (
    SingleLineVersionAction,
    format_build_info,
    format_version_banner,
    get_build_info,
)
from bitcoin_audit_worker.webhook import WorkerWebhookNotifier, _redact_text

MAX_REQUEST_BYTES = 65_536
MAX_DYNAMIC_REQUEST_BYTES = 2_097_152
MAX_EVAL_REQUEST_BYTES = 524_288
ANALYZE_CLONE_LOCK_TIMEOUT_S = 10.0
MAX_EVAL_PAYLOAD_BYTES = 262_144
MAX_EVAL_SEEDS = 256
MAX_CONCURRENT_CONNECTIONS = 32
REQUEST_SOCKET_TIMEOUT_S = 10.0
MAX_TOKEN_FILE_BYTES = 16_384
MAX_PR_TITLE_CHARS = 1024
MAX_CHANGED_FILES_ITEMS = 2000
MAX_CANDIDATE_TESTS_ITEMS = 2000
MAX_ANALYZE_DIFF_FILES = 500
_EVAL_TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
SUPPORTED_SUITES = ("static", "rag")
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8787
DEFAULT_CLONE_DIR = "/data/clone"
DEFAULT_RAG_INDEX_DIR = "/data/rag_index"
DEFAULT_REPO_URL = "https://github.com/bitcoin/bitcoin.git"
DEFAULT_RAG_TOP_K = 5
MIN_TIMEOUT_SCALE = 0.5
MAX_TIMEOUT_SCALE = 5.0

logger = logging.getLogger("bitcoin_audit_worker")

_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, tuple[int, int, str]] = {}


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


def _parse_token_file_bytes(raw_bytes: bytes) -> str:
    try:
        raw = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError:
        return ""
    if not raw:
        return ""
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                val = parsed.get("apiKey", "")
                if isinstance(val, str):
                    return val.strip()
        except json.JSONDecodeError:
            return ""
        return ""
    return raw.splitlines()[0].strip()


def load_auth_token(*, api_key: str = "", token_file: Path | str | None = None) -> str:
    """Load Bearer token from explicit api_key or token_file (JSON or plain text).

    Caches token_file reads keyed by (path, mtime_ns, size), refuses symlinks,
    and enforces a 16 KiB maximum file size cap.
    """
    direct = (api_key or "").strip()
    if direct:
        return direct
    if not token_file:
        return ""
    path = Path(token_file)
    cache_key = str(path)
    try:
        st = os.lstat(path)
    except OSError:
        with _TOKEN_CACHE_LOCK:
            _TOKEN_CACHE.pop(cache_key, None)
        return ""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ""
    if st.st_size > MAX_TOKEN_FILE_BYTES:
        return ""

    mtime_ns = int(st.st_mtime_ns)
    size = int(st.st_size)
    with _TOKEN_CACHE_LOCK:
        cached = _TOKEN_CACHE.get(cache_key)
        if cached is not None and cached[0] == mtime_ns and cached[1] == size:
            return cached[2]

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError:
        return ""
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_TOKEN_FILE_BYTES:
            return ""
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_TOKEN_FILE_BYTES:
            chunk = os.read(fd, MAX_TOKEN_FILE_BYTES + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_TOKEN_FILE_BYTES:
            return ""
        raw_bytes = b"".join(chunks)
        mtime_ns = int(fst.st_mtime_ns)
        size = int(fst.st_size)
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    token = _parse_token_file_bytes(raw_bytes)
    with _TOKEN_CACHE_LOCK:
        if len(_TOKEN_CACHE) >= 32:
            _TOKEN_CACHE.clear()
        _TOKEN_CACHE[cache_key] = (mtime_ns, size, token)
    return token


def redact_secret(text: str, token: str) -> str:
    """Redact any occurrence of the configured auth token and credential patterns from text."""
    if not text:
        return text
    extra = (token,) if token else ()
    return _redact_text(text, extra_secrets=extra)


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    auth_mode: str = "bearer"
    api_key: str = ""
    token_file: Path | None = None
    gateway_ip: str = ""
    clone_dir: Path = Path(DEFAULT_CLONE_DIR)
    rag_index_dir: Path = Path(DEFAULT_RAG_INDEX_DIR)
    bugs_jsonl_path: Path | None = None
    embedder_name: str = DEFAULT_EMBEDDER
    default_repo_url: str = DEFAULT_REPO_URL
    rag_top_k: int = DEFAULT_RAG_TOP_K
    triage_min_confidence: float = DEFAULT_TRIAGE_MIN_CONFIDENCE
    allow_local_repos: bool = False
    dynamic_enabled: bool = True
    worktree_dir: Path = Path("/data/worktrees/dynamic")
    build_dir: Path = Path("/data/build")
    fuzz_build_dir: Path = Path("/data/build-fuzz")
    ccache_dir: Path = Path("/data/ccache")
    fuzz_corpora_dir: Path = Path("/data/fuzz_corpora")
    tmp_dir: Path = Path("/data/tmp")
    tsan_build_dir: Path = Path("/data/build-tsan")
    tsan_libcxx_dir: Path = Path("/opt/tsan-libcxx")
    nowallet_build_dir: Path = Path("/data/build-nowallet")
    gcc_build_dir: Path = Path("/data/build-gcc")
    fuzz_nosan_build_dir: Path = Path("/data/build-fuzz-nosan")
    valgrind_build_dir: Path = Path("/data/build-valgrind")
    cov_build_dir: Path = Path("/data/build-cov")
    fuzz_discovered_dir: Path = Path("/data/fuzz_discovered")
    fuzz_crashes_dir: Path = Path("/data/fuzz_crashes")
    mutation_dir: Path = Path("/data/mutation")
    ccache_max_gb: int = 80
    build_jobs: int = 8
    link_jobs: int = 2
    ctest_jobs: int = 8
    unit_runs: int = 5
    functional_jobs: int = 6
    flake_runs: int = 10
    flake_jobs: int | None = None
    fuzz_enabled: bool = True
    fuzz_jobs: int = 2
    fuzz_rss_limit_mb: int = 4096
    fuzz_seconds: int = 180
    fuzz_deep_seconds: int = 300
    functional_scope: str = "candidate"
    valgrind_new_seeds_only: bool = True
    dynamic_timeout_s: float = 3600.0
    timeout_scale: float = 1.0
    mutation_enabled: bool = True
    tsan_enabled: bool = False
    tsan_ctest_jobs: int = 2
    tsan_functional_jobs: int = 1
    clang_tidy_enabled: bool = True
    alt_macro_probes_enabled: bool = True
    compile_matrix_enabled: bool = False
    valgrind_fuzz_enabled: bool = True
    fuzz_coverage_enabled: bool = True
    idle_fuzz_enabled: bool = True
    repro_verify_enabled: bool = True
    max_worker_ram_gb: int = 28
    min_host_free_ram_gb: int = 12
    startup_warmup_delay_s: float = 30.0
    webhook_url: str = ""
    webhook_timeout_s: float = 10.0
    allowed_repo_hosts: tuple[str, ...] = ()

    def to_dynamic_config(self) -> DynamicConfig:
        scale = max(
            MIN_TIMEOUT_SCALE,
            min(MAX_TIMEOUT_SCALE, _finite_float_or(self.timeout_scale, 1.0)),
        )
        return DynamicConfig(
            enabled=self.dynamic_enabled,
            worktree_dir=self.worktree_dir,
            build_dir=self.build_dir,
            fuzz_build_dir=self.fuzz_build_dir,
            ccache_dir=self.ccache_dir,
            fuzz_corpora_dir=self.fuzz_corpora_dir,
            tmp_dir=self.tmp_dir,
            tsan_build_dir=self.tsan_build_dir,
            tsan_libcxx_dir=self.tsan_libcxx_dir,
            nowallet_build_dir=self.nowallet_build_dir,
            gcc_build_dir=self.gcc_build_dir,
            fuzz_nosan_build_dir=self.fuzz_nosan_build_dir,
            valgrind_build_dir=self.valgrind_build_dir,
            cov_build_dir=self.cov_build_dir,
            fuzz_discovered_dir=self.fuzz_discovered_dir,
            fuzz_crashes_dir=self.fuzz_crashes_dir,
            mutation_dir=self.mutation_dir,
            ccache_max_gb=self.ccache_max_gb,
            build_jobs=self.build_jobs,
            link_jobs=self.link_jobs,
            ctest_jobs=self.ctest_jobs,
            ctest_timeout_s=round(1200.0 * scale, 1),
            unit_runs=self.unit_runs,
            unit_timeout_s=round(300.0 * scale, 1),
            functional_jobs=self.functional_jobs,
            functional_timeout_factor=max(2, math.ceil(2 * scale)),
            functional_timeout_s=max(2700.0, float(self.dynamic_timeout_s) * 0.6),
            flake_runs=self.flake_runs,
            flake_jobs=(
                max(1, self.flake_jobs)
                if self.flake_jobs is not None
                else max(1, min(2, self.functional_jobs))
            ),
            flake_timeout_s=round(1200.0 * scale, 1),
            fuzz_enabled=self.fuzz_enabled,
            fuzz_jobs=self.fuzz_jobs,
            fuzz_rss_limit_mb=self.fuzz_rss_limit_mb,
            fuzz_seconds_per_target=self.fuzz_seconds,
            fuzz_deep_seconds=self.fuzz_deep_seconds,
            fuzz_pure_seconds_per_target=self.fuzz_deep_seconds,
            fuzz_timeout_s=round(1200.0 * scale, 1),
            functional_scope=self.functional_scope,
            valgrind_new_seeds_only=self.valgrind_new_seeds_only,
            overall_timeout_s=self.dynamic_timeout_s,
            warmup_repo_url=self.default_repo_url,
            mutation_enabled=self.mutation_enabled,
            tsan_enabled=self.tsan_enabled,
            tsan_ctest_jobs=self.tsan_ctest_jobs,
            tsan_functional_jobs=self.tsan_functional_jobs,
            clang_tidy_enabled=self.clang_tidy_enabled,
            alt_macro_probes_enabled=self.alt_macro_probes_enabled,
            compile_matrix_enabled=self.compile_matrix_enabled,
            valgrind_fuzz_enabled=self.valgrind_fuzz_enabled,
            fuzz_coverage_enabled=self.fuzz_coverage_enabled,
            idle_fuzz_enabled=self.idle_fuzz_enabled,
            repro_verify_enabled=self.repro_verify_enabled,
            tsan_timeout_s=round(1200.0 * scale, 1),
            clang_tidy_timeout_s=round(120.0 * scale, 1),
            alt_macro_probe_timeout_s=round(300.0 * scale, 1),
            compile_matrix_timeout_s=round(600.0 * scale, 1),
            valgrind_timeout_s=round(900.0 * scale, 1),
            fuzz_coverage_target_timeout_s=round(300.0 * scale, 1),
            mutation_timeout_s=round(1200.0 * scale, 1),
            mutation_mutant_timeout_s=round(90.0 * scale, 1),
            bench_sanity_timeout_s=round(600.0 * scale, 1),
            lint_timeout_s=round(60.0 * scale, 1),
            max_worker_ram_gb=self.max_worker_ram_gb,
            min_host_free_ram_gb=self.min_host_free_ram_gb,
            startup_warmup_delay_s=self.startup_warmup_delay_s,
        )


class WorkerHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server holding shared git, static, RAG, and dynamic components."""

    daemon_threads = True
    allow_reuse_address = True
    # Raise TCP listen backlog above stdlib's default of 5 so concurrent
    # health/API bursts do not trigger kernel SYN drops and 1-3s retransmits.
    request_queue_size = max(64, MAX_CONCURRENT_CONNECTIONS)

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        config: WorkerConfig,
        git_manager: GitCloneManager,
        static_analyzer: StaticAnalyzer,
        rag_engine: RagEngine,
        dynamic_manager: DynamicJobManager | None = None,
        webhook_notifier: WorkerWebhookNotifier | None = None,
        max_concurrent_connections: int = MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.static_analyzer = static_analyzer
        self.rag_engine = rag_engine
        self._conn_semaphore = threading.BoundedSemaphore(max(1, int(max_concurrent_connections)))
        self.webhook_notifier = webhook_notifier or WorkerWebhookNotifier(
            config.webhook_url,
            timeout_s=config.webhook_timeout_s,
            extra_secrets=(config.api_key,) if config.api_key else (),
            secrets_provider=self.collect_secrets,
        )
        self.dynamic_manager = dynamic_manager or DynamicJobManager(
            config.to_dynamic_config(),
            git_manager,
            static_analyzer=static_analyzer,
            webhook_notifier=self.webhook_notifier,
        )
        self.trusted_proxy_ips = self._build_trusted_ips(config.gateway_ip)
        super().__init__(server_address, RequestHandlerClass)

    def _reject_overloaded_request(self, request: Any) -> None:
        body = b'{"error": "Worker overloaded; retry shortly."}\n'
        resp = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: application/json; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Cache-Control: no-store\r\n"
            b"Connection: close\r\n"
            b"\r\n"
            + body
        )
        try:
            request.settimeout(1.0)
            request.sendall(resp)
            try:
                request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                request.settimeout(0.05)
                for _ in range(2):
                    chunk = request.recv(4096)
                    if not chunk:
                        break
            except OSError:
                pass
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def _bounded_process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            self._reject_overloaded_request(request)
            return
        try:
            t = threading.Thread(
                target=self._bounded_process_request_thread,
                args=(request, client_address),
                daemon=self.daemon_threads,
            )
            t.start()
        except BaseException:
            self._conn_semaphore.release()
            self.shutdown_request(request)
            raise

    def collect_secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        tok = self.current_auth_token()
        if tok:
            secrets.append(tok)
        if self.config.api_key and self.config.api_key not in secrets:
            secrets.append(self.config.api_key)
        if self.config.webhook_url and self.config.webhook_url not in secrets:
            secrets.append(self.config.webhook_url)
        return tuple(secrets)

    def redact_text(self, text: str) -> str:
        return _redact_text(text, extra_secrets=self.collect_secrets())

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc_type, exc_val, _ = sys.exc_info()
        super().handle_error(request, client_address)
        if exc_val is not None:
            secrets = self.collect_secrets()
            self.webhook_notifier.notify_error(
                category="http_unhandled",
                summary=f"Unhandled HTTP server exception ({exc_type.__name__ if exc_type else 'Error'})",
                details=_redact_text(str(exc_val), extra_secrets=secrets),
                dedup_key=f"http_unhandled:{exc_type.__name__ if exc_type else 'Error'}",
                extra_secrets=secrets,
            )

    @staticmethod
    def _build_trusted_ips(gateway_ip: str) -> frozenset[str]:
        ips = {"127.0.0.1", "::1"}
        norm_gw = normalize_ip(gateway_ip)
        if norm_gw:
            ips.add(norm_gw)
        return frozenset(ips)

    def current_auth_token(self) -> str:
        return load_auth_token(
            api_key=self.config.api_key,
            token_file=self.config.token_file,
        )


class WorkerRequestHandler(BaseHTTPRequestHandler):
    """HTTP JSON request handler for /v1/health, /v1/analyze, and /v1/reindex."""

    server: WorkerHTTPServer
    protocol_version = "HTTP/1.1"
    timeout = REQUEST_SOCKET_TIMEOUT_S

    _QUIET_POLL_RE = re.compile(
        r'^"GET\s+(?:/v1/health|/v1/dynamic/jobs/[0-9a-fA-F-]+|/v1/dynamic/fuzz/crashes)(?:\?[^"]*)?\s+HTTP/[0-9.]+"\s+200\b'
    )

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = format % args if args else format
        redact_fn = getattr(self.server, "redact_text", None)
        if callable(redact_fn):
            redacted = redact_fn(msg)
        else:
            token = self.server.current_auth_token() if hasattr(self.server, "current_auth_token") else ""
            redacted = redact_secret(msg, token)
        if self._QUIET_POLL_RE.match(msg.strip()):
            logger.debug("%s - %s", self.address_string(), redacted)
            return
        logger.info("%s - %s", self.address_string(), redacted)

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

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        if status_code >= 400 and isinstance(payload, dict) and isinstance(payload.get("error"), str):
            redact_fn = getattr(self.server, "redact_text", None)
            if callable(redact_fn):
                payload = dict(payload)
                payload["error"] = redact_fn(payload["error"])
            else:
                tok_fn = getattr(self.server, "current_auth_token", None)
                token = tok_fn() if callable(tok_fn) else ""
                if token:
                    payload = dict(payload)
                    payload["error"] = redact_secret(payload["error"], token)
        body = (json.dumps(payload, allow_nan=False) + "\n").encode("utf-8")
        self.close_connection = True
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

        # Never drain unauthenticated (401/403), timed-out (408), or chunked (501) bodies.
        if status_code == 413 or (
            status_code >= 400
            and status_code not in (401, 403, 408, 501)
            and not getattr(self, "_body_consumed", False)
        ):
            raw_len = self.headers.get("Content-Length") if getattr(self, "headers", None) is not None else None
            hint = 0
            if raw_len is not None:
                stripped = raw_len.strip()
                if stripped.isascii() and stripped.isdigit():
                    parsed = int(stripped)
                    if parsed > 0:
                        hint = parsed
            if status_code == 413 or hint > 0:
                self._drain_and_half_close(unread_hint=hint)

    def _check_origin(self) -> bool:
        """Reject cross-origin browser requests (any non-empty Origin header)."""
        raw_origin = self.headers.get("Origin")
        if raw_origin is not None and raw_origin.strip():
            self._send_json(403, {"error": "Cross-origin requests are not allowed"})
            return False
        return True

    def _check_auth(self, *, allow_proxy_health: bool = False) -> tuple[bool, bool]:
        """Validate request auth and return (authorized, is_minimal_proxy_health).

        In `proxy` mode, IP-only access (from loopback / trusted gateway IP without
        an Authorization header) is strictly limited to minimal `GET /v1/health`.
        All state-changing POST endpoints and all `/v1/dynamic/*` / `/v1/analyze` /
        `/v1/reindex` endpoints ALWAYS require a valid Bearer token.
        """
        expected = self.server.current_auth_token()
        mode = self.server.config.auth_mode.lower()
        client_ip = normalize_ip(self.client_address[0] if self.client_address else "")

        if mode not in ("bearer", "proxy"):
            self._send_json(401, {"error": "unauthorized"})
            return False, False

        auth_header = (self.headers.get("Authorization") or "").strip()
        if auth_header:
            if not expected:
                self._send_json(401, {"error": "unauthorized"})
                return False, False
            parts = auth_header.split(None, 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                self._send_json(401, {"error": "unauthorized"})
                return False, False
            provided = parts[1].strip()
            if not provided or not hmac.compare_digest(
                provided.encode("utf-8"),
                expected.encode("utf-8"),
            ):
                self._send_json(401, {"error": "unauthorized"})
                return False, False
            return True, False

        if mode == "proxy" and allow_proxy_health and client_ip in self.server.trusted_proxy_ips:
            return True, True

        self._send_json(401, {"error": "unauthorized"})
        return False, False

    def _read_bounded_body(
        self,
        *,
        allow_empty: bool = False,
        max_bytes: int = MAX_REQUEST_BYTES,
        require_json_ct: bool = True,
    ) -> tuple[bytes | None, int | None, dict[str, Any] | None]:
        self._body_consumed = False
        if self.headers.get_all("Transfer-Encoding"):
            return None, 501, {"error": "Transfer-Encoding is not supported"}

        cl_headers = self.headers.get_all("Content-Length") or []
        if not cl_headers:
            if allow_empty:
                self._body_consumed = True
                return b"", None, None
            return None, 400, {"error": "Missing Content-Length header"}

        normalized_cls: set[str] = set()
        for raw_cl in cl_headers:
            stripped = str(raw_cl).strip()
            if not stripped or not stripped.isascii() or not stripped.isdigit():
                return None, 400, {"error": "Invalid Content-Length header"}
            normalized_cls.add(stripped)
        if len(normalized_cls) > 1:
            return None, 400, {"error": "Conflicting Content-Length headers"}

        content_length = int(next(iter(normalized_cls)))
        if content_length > max_bytes:
            return None, 413, {"error": f"Request body exceeds {max_bytes} byte limit"}
        if content_length == 0:
            self._body_consumed = True
            return b"", None, None

        if require_json_ct:
            raw_ct = (self.headers.get("Content-Type") or "").strip()
            media_type = raw_ct.split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                return None, 415, {"error": "Content-Type must be application/json"}

        try:
            raw = self.rfile.read(content_length)
        except (socket.timeout, TimeoutError):
            return None, 408, {"error": "Request body read timed out"}
        except OSError:
            return None, 400, {"error": "Failed to read request body"}

        if len(raw) < content_length:
            return None, 400, {"error": "Incomplete request body"}
        if len(raw) > max_bytes:
            return None, 413, {"error": f"Request body exceeds {max_bytes} byte limit"}
        self._body_consumed = True
        return raw, None, None

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_origin():
            return
        path, _, query_str = self.path.partition("?")
        authorized, minimal_proxy_health = self._check_auth(allow_proxy_health=(path == "/v1/health"))
        if not authorized:
            return
        if path == "/v1/health":
            query_params = parse_qs(query_str, keep_blank_values=False) if query_str else {}
            minimal_requested = any(
                str(v).strip().lower() in ("1", "true", "yes")
                for v in query_params.get("minimal", [])
            )
            self._handle_health(
                minimal=minimal_proxy_health or minimal_requested,
                authenticated=not minimal_proxy_health,
            )
            return
        if path == "/v1/dynamic/fuzz/crashes":
            self._handle_get_fuzz_crashes()
            return
        if path.startswith("/v1/dynamic/jobs/"):
            job_id = path[len("/v1/dynamic/jobs/"):]
            if job_id and "/" not in job_id:
                self._handle_get_dynamic_job(job_id)
                return
        self._send_json(404, {"error": "not found"})

    def _handle_get_fuzz_crashes(self) -> None:
        if not self.server.config.dynamic_enabled:
            self._send_json(503, {"error": "Dynamic verification is disabled on this worker."})
            return
        payload = fuzz_deep_runner.list_private_crashes(self.server.dynamic_manager.config.fuzz_crashes_dir)
        self._send_json(200, payload)

    def _handle_health(self, *, minimal: bool = False, authenticated: bool = True) -> None:
        rag_status = self.server.rag_engine.status()
        rag_state = rag_status.get("state", "idle")
        ready = rag_state == "ready"
        if ready:
            overall_status = "ok"
            code = 200
        elif rag_state == "error":
            overall_status = "error"
            code = 503
        else:
            overall_status = "indexing"
            code = 503

        if minimal:
            if authenticated:
                self._send_json(
                    code,
                    {
                        "status": overall_status,
                        "ready": ready,
                        "rag": {
                            "state": rag_state,
                            "error": str(rag_status.get("error") or ""),
                        },
                    },
                )
            else:
                self._send_json(code, {"status": overall_status, "ready": ready})
            return

        dyn_status = dict(self.server.dynamic_manager.status())
        dyn_status.setdefault(
            "repro_verify_enabled",
            bool(self.server.config.repro_verify_enabled),
        )
        dyn_status.setdefault("differential_repro_supported", True)
        suites_avail = list(SUPPORTED_SUITES)
        if dyn_status.get("enabled"):
            suites_avail.extend(DYNAMIC_SUITES)
        repro_enabled = bool(
            self.server.config.repro_verify_enabled and self.server.config.dynamic_enabled
        )
        capabilities = ["analyze_patch", "worker_log_summary"]
        if repro_enabled:
            capabilities.append("verify_repro")
            capabilities.append("differential_repro")

        build_info = get_build_info()
        payload = {
            "status": overall_status,
            "ready": ready,
            "version": __version__,
            "build": {
                "git_sha": build_info.git_sha,
                "src_sha": build_info.src_sha,
                "built_at": build_info.built_at,
            },
            "suites_available": suites_avail,
            "capabilities": capabilities,
            "repro_verify_enabled": repro_enabled,
            "differential_repro_supported": True,
            "rag": rag_status,
            "clone": {
                "present": self.server.git_manager.has_clone(),
            },
            "dynamic": dyn_status,
        }
        self._send_json(code, payload)

    def _handle_get_dynamic_job(self, job_id: str) -> None:
        job = self.server.dynamic_manager.get_job(job_id)
        if job is None:
            self._send_json(404, {"error": "Dynamic job not found"})
            return
        self._send_json(200, job)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_origin():
            return
        authorized, _ = self._check_auth(allow_proxy_health=False)
        if not authorized:
            return
        path = self.path.split("?", 1)[0]
        if path == "/v1/analyze":
            self._handle_analyze()
            return
        if path == "/v1/reindex":
            self._handle_reindex()
            return
        if path == "/v1/dynamic/jobs":
            self._handle_submit_dynamic_job()
            return
        if path == "/v1/dynamic/warmup":
            self._handle_dynamic_warmup()
            return
        if path == "/v1/dynamic/dry-run":
            self._handle_dynamic_dry_run()
            return
        if path == "/v1/dynamic/clear-cache":
            self._handle_dynamic_clear_cache()
            return
        if path == "/v1/dynamic/fuzz/idle":
            self._handle_dynamic_fuzz_idle()
            return
        if path == "/v1/dynamic/eval-harness":
            self._handle_submit_eval_harness()
            return
        if path == "/v1/dynamic/verify-repro":
            self._handle_submit_repro_job()
            return
        self._send_json(404, {"error": "not found"})

    def _handle_dynamic_fuzz_idle(self) -> None:
        if not self.server.config.dynamic_enabled:
            self._send_json(503, {"error": "Dynamic verification is disabled on this worker."})
            return
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        action = "status"
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return
            raw_action = body.get("action", "status")
            if not isinstance(raw_action, str) or raw_action not in ("start", "stop", "status"):
                self._send_json(400, {"error": "action must be 'start', 'stop', or 'status'"})
                return
            action = raw_action

        dm = self.server.dynamic_manager
        if action == "start":
            res = dm.idle_fuzzer.resume(clear_manual=True)
            self._send_json(200, res)
            return
        if action == "stop":
            res = dm.idle_fuzzer.pause_and_wait(manual=True)
            self._send_json(200, res)
            return
        self._send_json(200, dm.idle_fuzzer.status())

    def _handle_submit_eval_harness(self) -> None:
        if not self.server.config.dynamic_enabled:
            self._send_json(503, {"error": "Dynamic verification is disabled on this worker."})
            return
        raw, err_code, err_body = self._read_bounded_body(
            allow_empty=False,
            max_bytes=MAX_EVAL_REQUEST_BYTES,
        )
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

        allow_local = self.server.config.allow_local_repos
        allowed_hosts = self.server.git_manager.allowed_repo_hosts
        raw_repo_url = body.get("repo_url")
        if raw_repo_url is None:
            raw_repo_url = self.server.config.default_repo_url
        try:
            repo_url = validate_repo_url(
                raw_repo_url,
                allow_local_repos=allow_local,
                allowed_repo_hosts=allowed_hosts,
            )
            head_sha = validate_sha(body.get("head_sha", ""), "head_sha")
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return

        mode = body.get("mode")
        if not isinstance(mode, str) or mode not in ("functional_script", "fuzz_inputs"):
            self._send_json(400, {"error": "mode must be 'functional_script' or 'fuzz_inputs'"})
            return

        target = body.get("target")
        if (
            not isinstance(target, str)
            or not _EVAL_TARGET_RE.fullmatch(target)
            or not fuzz_deep_runner.is_safe_fuzz_target(target)
        ):
            self._send_json(400, {"error": "Invalid target identifier"})
            return

        timeout_s = body.get("timeout_s", 60.0)
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
            self._send_json(400, {"error": "timeout_s must be a number between 1.0 and 120.0"})
            return
        timeout_val = float(timeout_s)
        if not math.isfinite(timeout_val) or timeout_val < 1.0 or timeout_val > 120.0:
            self._send_json(400, {"error": "timeout_s must be between 1.0 and 120.0"})
            return

        payload_b64 = body.get("payload_b64")
        if not isinstance(payload_b64, str) or not payload_b64.strip():
            self._send_json(400, {"error": "payload_b64 must be a non-empty base64 string"})
            return
        try:
            decoded = base64.b64decode(payload_b64, validate=True)
        except (binascii.Error, ValueError):
            self._send_json(400, {"error": "payload_b64 is not valid base64"})
            return
        if len(decoded) > MAX_EVAL_PAYLOAD_BYTES:
            self._send_json(413, {"error": f"Decoded payload exceeds {MAX_EVAL_PAYLOAD_BYTES} byte limit"})
            return

        if mode == "functional_script":
            try:
                script_text = decoded.decode("utf-8")
                repro_runner.validate_python_test_code(script_text)
            except UnicodeDecodeError:
                self._send_json(400, {"error": "functional_script payload must be valid UTF-8"})
                return
            except ValueError as exc:
                self._send_json(400, {"error": self.server.redact_text(str(exc))})
                return

        seed_blobs: list[bytes] | None = None
        if mode == "fuzz_inputs":
            stripped = decoded.lstrip()
            if stripped.startswith(b"{"):
                try:
                    parsed_obj = json.loads(decoded.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed_obj = None
                if isinstance(parsed_obj, dict) and "seeds_b64" in parsed_obj:
                    raw_seeds = parsed_obj["seeds_b64"]
                    if not isinstance(raw_seeds, list) or not raw_seeds or len(raw_seeds) > MAX_EVAL_SEEDS:
                        self._send_json(400, {"error": f"seeds_b64 must be a non-empty list of at most {MAX_EVAL_SEEDS} entries"})
                        return
                    seed_blobs = []
                    total_seed_bytes = 0
                    for entry in raw_seeds:
                        if not isinstance(entry, str) or not entry:
                            self._send_json(400, {"error": "Every seeds_b64 entry must be a non-empty base64 string"})
                            return
                        try:
                            blob = base64.b64decode(entry, validate=True)
                        except (binascii.Error, ValueError):
                            self._send_json(400, {"error": "Invalid base64 entry in seeds_b64"})
                            return
                        total_seed_bytes += len(blob)
                        if total_seed_bytes > MAX_EVAL_PAYLOAD_BYTES:
                            self._send_json(413, {"error": f"Total decoded seeds exceed {MAX_EVAL_PAYLOAD_BYTES} byte limit"})
                            return
                        seed_blobs.append(blob)

        try:
            queued = self.server.dynamic_manager.submit_eval_job(
                {
                    "repo_url": repo_url,
                    "head_sha": head_sha,
                    "mode": mode,
                    "target": target,
                    "timeout_s": timeout_val,
                    "payload_bytes": decoded,
                    "seed_blobs": seed_blobs,
                }
            )
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": redact_secret(str(exc), self.server.current_auth_token())})
            return

        self._send_json(202, queued)

    def _handle_submit_repro_job(self) -> None:
        if not self.server.config.dynamic_enabled:
            self._send_json(503, {"error": "Dynamic verification is disabled on this worker."})
            return
        if not self.server.config.repro_verify_enabled:
            self._send_json(503, {"error": "Repro verification is disabled on this worker."})
            return

        raw, err_code, err_body = self._read_bounded_body(
            allow_empty=False,
            max_bytes=MAX_DYNAMIC_REQUEST_BYTES,
        )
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

        allow_local = self.server.config.allow_local_repos
        allowed_hosts = self.server.git_manager.allowed_repo_hosts
        raw_repo_url = body.get("repo_url")
        if raw_repo_url is None:
            raw_repo_url = self.server.config.default_repo_url
        try:
            repo_url = validate_repo_url(
                raw_repo_url,
                allow_local_repos=allow_local,
                allowed_repo_hosts=allowed_hosts,
            )
            base_sha = validate_sha(body.get("base_sha", ""), "base_sha")
            head_sha = validate_sha(body.get("head_sha", ""), "head_sha")
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return

        pr_number = body.get("pr_number")
        if pr_number is not None:
            if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
                self._send_json(400, {"error": "pr_number must be a positive integer or null"})
                return

        patch_text = body.get("patch_text", "")
        if patch_text is None:
            patch_text = ""
        if not isinstance(patch_text, str):
            self._send_json(400, {"error": "patch_text must be a string"})
            return
        if len(patch_text.encode("utf-8")) > MAX_PATCH_BYTES:
            self._send_json(413, {"error": f"patch_text exceeds {MAX_PATCH_BYTES} byte limit"})
            return
        if patch_text and base_sha != head_sha:
            self._send_json(400, {"error": "base_sha and head_sha must match when patch_text is non-empty"})
            return
        if patch_text:
            try:
                reject_unsafe_patch_text(patch_text)
            except ValueError as exc:
                self._send_json(400, {"error": self.server.redact_text(str(exc))})
                return

        changed_files: list[str]
        if "changed_files" not in body or body["changed_files"] is None:
            changed_files = []
        else:
            raw_cf = body["changed_files"]
            if not isinstance(raw_cf, list) or not all(isinstance(p, str) for p in raw_cf):
                self._send_json(400, {"error": "changed_files must be a list of strings"})
                return
            if len(raw_cf) > MAX_CHANGED_FILES_ITEMS:
                self._send_json(
                    400,
                    {"error": f"changed_files exceeds limit of {MAX_CHANGED_FILES_ITEMS} entries"},
                )
                return
            changed_files = list(raw_cf)

        try:
            validated_spec = repro_runner.validate_repro_spec(body)
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return

        try:
            queued = self.server.dynamic_manager.submit_repro_job(
                {
                    "repo_url": repo_url,
                    "base_sha": base_sha,
                    "head_sha": head_sha,
                    "pr_number": pr_number,
                    "patch_text": patch_text,
                    "changed_files": changed_files,
                    **validated_spec,
                    "fuzz_target": validated_spec.get("fuzz_target", ""),
                    "input_b64": validated_spec.get("input_b64", ""),
                    "input_builder": validated_spec.get("input_builder", ""),
                    "differential": bool(validated_spec.get("differential", False)),
                    "harvest_fuzz_seed": bool(validated_spec.get("harvest_fuzz_seed", False)),
                }
            )
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": self.server.redact_text(str(exc))})
            return

        self._send_json(202, queued)

    def _handle_dynamic_warmup(self) -> None:
        _raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return
        token = self.server.current_auth_token()
        try:
            res = self.server.dynamic_manager.start_warmup(async_=True)
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": redact_secret(str(exc), token)})
            return
        except DynamicConflictError as exc:
            self._send_json(409, {"error": redact_secret(str(exc), token)})
            return
        self._send_json(202, res)

    def _handle_dynamic_dry_run(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        commit_sha = ""
        mode = "full"
        repo_url = self.server.config.default_repo_url
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return
            raw_sha = body.get("commit_sha")
            if raw_sha is not None:
                if not isinstance(raw_sha, str):
                    self._send_json(400, {"error": "commit_sha must be a string"})
                    return
                commit_sha = raw_sha.strip()
            raw_mode = body.get("mode")
            if raw_mode is not None:
                if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in ("full", "auto"):
                    self._send_json(400, {"error": "mode must be 'full' or 'auto'"})
                    return
                mode = raw_mode.strip().lower()
            raw_repo = body.get("repo_url")
            if raw_repo is not None:
                if not isinstance(raw_repo, str) or not raw_repo.strip():
                    self._send_json(400, {"error": "repo_url must be a non-empty string"})
                    return
                repo_url = raw_repo.strip()
                try:
                    repo_url = validate_repo_url(
                        repo_url,
                        allow_local_repos=self.server.config.allow_local_repos,
                        allowed_repo_hosts=self.server.git_manager.allowed_repo_hosts,
                    )
                except ValueError as exc:
                    self._send_json(400, {"error": self.server.redact_text(str(exc))})
                    return

        try:
            res = self.server.dynamic_manager.submit_dry_run_job(
                repo_url=repo_url,
                commit_sha=commit_sha,
                mode=mode,
            )
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": self.server.redact_text(str(exc))})
            return
        except DynamicConflictError as exc:
            self._send_json(409, {"error": self.server.redact_text(str(exc))})
            return
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return
        except Exception as exc:
            logger.exception("Dynamic dry-run submission failed: %s", exc)
            secrets = self.server.collect_secrets()
            redacted_err = self.server.redact_text(str(exc))
            self.server.webhook_notifier.notify_error(
                category="http_500",
                summary="POST /v1/dynamic/dry-run returned HTTP 500",
                details=redacted_err,
                dedup_key="http_500:/v1/dynamic/dry-run",
                extra_secrets=secrets,
            )
            self._send_json(500, {"error": redacted_err})
            return
        self._send_json(202, res)

    def _handle_dynamic_clear_cache(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        clear_flags: dict[str, bool] = {
            "clear_build": True,
            "clear_fuzz_build": True,
            "clear_ccache": True,
            "clear_fuzz_corpora": False,
            "clear_tsan_build": False,
            "clear_nowallet_build": False,
            "clear_gcc_build": False,
            "clear_fuzz_nosan_build": False,
            "clear_valgrind_build": False,
            "clear_cov_build": False,
            "clear_fuzz_discovered": False,
            "clear_mutation": False,
        }
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return
            for key in list(clear_flags):
                if key in body:
                    if not isinstance(body[key], bool):
                        self._send_json(400, {"error": f"{key!r} must be a boolean"})
                        return
                    clear_flags[key] = body[key]

        token = self.server.current_auth_token()
        try:
            res = self.server.dynamic_manager.clear_cache(**clear_flags)
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": redact_secret(str(exc), token)})
            return
        except DynamicConflictError as exc:
            self._send_json(409, {"error": redact_secret(str(exc), token)})
            return
        self._send_json(200, res)

    def _handle_submit_dynamic_job(self) -> None:
        if not self.server.config.dynamic_enabled:
            self._send_json(503, {"error": "Dynamic verification is disabled on this worker."})
            return

        raw, err_code, err_body = self._read_bounded_body(
            allow_empty=False,
            max_bytes=MAX_DYNAMIC_REQUEST_BYTES,
        )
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

        allow_local = self.server.config.allow_local_repos
        allowed_hosts = self.server.git_manager.allowed_repo_hosts
        raw_repo_url = body.get("repo_url")
        if raw_repo_url is None:
            raw_repo_url = self.server.config.default_repo_url
        try:
            repo_url = validate_repo_url(
                raw_repo_url,
                allow_local_repos=allow_local,
                allowed_repo_hosts=allowed_hosts,
            )
            base_sha = validate_sha(body.get("base_sha", ""), "base_sha")
            head_sha = validate_sha(body.get("head_sha", ""), "head_sha")
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return

        pr_number = body.get("pr_number")
        if pr_number is not None:
            if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
                self._send_json(400, {"error": "pr_number must be a positive integer or null"})
                return

        priority = body.get("priority", "high")
        if not isinstance(priority, str) or priority not in ("high", "low"):
            self._send_json(400, {"error": "priority must be 'high' or 'low'"})
            return

        has_prod_cpp_changes = body.get("has_prod_cpp_changes", False)
        if not isinstance(has_prod_cpp_changes, bool):
            self._send_json(400, {"error": "has_prod_cpp_changes must be a boolean"})
            return

        raw_suites = body.get("suites")
        if (
            not isinstance(raw_suites, list)
            or not raw_suites
            or not all(isinstance(s, str) for s in raw_suites)
        ):
            self._send_json(
                400,
                {
                    "error": "suites must be a non-empty list of strings",
                    "supported_suites": list(DYNAMIC_SUITES),
                },
            )
            return
        unsupported = [s for s in raw_suites if s not in DYNAMIC_SUITES]
        if unsupported:
            self._send_json(
                400,
                {
                    "error": f"Unsupported dynamic suite(s): {', '.join(unsupported)}",
                    "supported_suites": list(DYNAMIC_SUITES),
                },
            )
            return
        suites = list(dict.fromkeys(raw_suites))

        changed_files: list[str] | None
        if "changed_files" not in body or body["changed_files"] is None:
            changed_files = None
        else:
            raw_cf = body["changed_files"]
            if not isinstance(raw_cf, list) or not all(isinstance(p, str) for p in raw_cf):
                self._send_json(400, {"error": "changed_files must be a list of strings"})
                return
            if len(raw_cf) > MAX_CHANGED_FILES_ITEMS:
                self._send_json(
                    400,
                    {"error": f"changed_files exceeds limit of {MAX_CHANGED_FILES_ITEMS} entries"},
                )
                return
            changed_files = list(raw_cf)

        candidate_tests: dict[str, list[str]] = {}
        raw_ct = body.get("candidate_tests")
        if raw_ct is not None:
            if not isinstance(raw_ct, dict):
                self._send_json(400, {"error": "candidate_tests must be an object"})
                return
            total_ct_items = 0
            for cat in ("functional", "unit", "fuzz"):
                if cat in raw_ct and raw_ct[cat] is not None:
                    raw_items = raw_ct[cat]
                    if not isinstance(raw_items, list):
                        self._send_json(400, {"error": f"candidate_tests.{cat} must be a list"})
                        return
                    total_ct_items += len(raw_items)
                    if total_ct_items > MAX_CANDIDATE_TESTS_ITEMS:
                        self._send_json(
                            400,
                            {
                                "error": f"candidate_tests exceeds limit of {MAX_CANDIDATE_TESTS_ITEMS} entries"
                            },
                        )
                        return
                    norm_items: list[str] = []
                    for item in raw_items:
                        if isinstance(item, str):
                            val = item.strip()
                        elif isinstance(item, dict):
                            raw_tid = item.get("test_id")
                            if not isinstance(raw_tid, str):
                                self._send_json(400, {"error": f"candidate_tests.{cat} items must be strings or objects with 'test_id'"})
                                return
                            val = raw_tid.strip()
                        else:
                            self._send_json(400, {"error": f"candidate_tests.{cat} items must be strings or objects with 'test_id'"})
                            return
                        if val:
                            norm_items.append(val)
                    candidate_tests[cat] = norm_items

        patch_text = body.get("patch_text", "")
        if patch_text is None:
            patch_text = ""
        if not isinstance(patch_text, str):
            self._send_json(400, {"error": "patch_text must be a string"})
            return
        if len(patch_text.encode("utf-8")) > MAX_PATCH_BYTES:
            self._send_json(413, {"error": f"patch_text exceeds {MAX_PATCH_BYTES} byte limit"})
            return
        if patch_text and base_sha != head_sha:
            self._send_json(400, {"error": "base_sha and head_sha must match when patch_text is non-empty"})
            return
        if patch_text:
            try:
                reject_unsafe_patch_text(patch_text)
            except ValueError as exc:
                self._send_json(400, {"error": self.server.redact_text(str(exc))})
                return

        try:
            queued = self.server.dynamic_manager.submit_job(
                {
                    "repo_url": repo_url,
                    "base_sha": base_sha,
                    "head_sha": head_sha,
                    "pr_number": pr_number,
                    "priority": priority,
                    "has_prod_cpp_changes": has_prod_cpp_changes,
                    "suites": suites,
                    "changed_files": changed_files,
                    "candidate_tests": candidate_tests,
                    "patch_text": patch_text,
                }
            )
        except DynamicDisabledError as exc:
            self._send_json(503, {"error": self.server.redact_text(str(exc))})
            return

        self._send_json(202, queued)

    def _handle_reindex(self) -> None:
        raw, err_code, err_body = self._read_bounded_body(allow_empty=True)
        if err_code is not None and err_body is not None:
            self._send_json(err_code, err_body)
            return

        async_rebuild = True
        if raw:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "Malformed JSON body"})
                return
            if not isinstance(body, dict):
                self._send_json(400, {"error": "Request JSON must be an object"})
                return
            if "async" in body:
                if not isinstance(body["async"], bool):
                    self._send_json(400, {"error": "'async' must be a boolean"})
                    return
                async_rebuild = body["async"]

        rag_status = self.server.rag_engine.rebuild(async_=async_rebuild)
        state = rag_status.get("state", "indexing")
        rebuilding = bool(rag_status.get("rebuilding", False))
        if rebuilding or state == "indexing":
            status = "indexing"
            code = 202
        elif state == "ready":
            status = "ok"
            code = 200
        elif state == "error":
            status = "error"
            code = 200
        else:
            status = "indexing"
            code = 202
        self._send_json(code, {"status": status, "rag": rag_status})

    def _handle_analyze(self) -> None:
        started = time.monotonic()
        raw, err_code, err_body = self._read_bounded_body(
            allow_empty=False,
            max_bytes=MAX_DYNAMIC_REQUEST_BYTES,
        )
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
        if len(raw or b"") > MAX_REQUEST_BYTES and not body.get("patch_text"):
            self._send_json(413, {"error": f"Request body exceeds {MAX_REQUEST_BYTES} byte limit"})
            return

        allow_local = self.server.config.allow_local_repos
        allowed_hosts = self.server.git_manager.allowed_repo_hosts
        raw_repo_url = body.get("repo_url")
        if raw_repo_url is None:
            raw_repo_url = self.server.config.default_repo_url
        try:
            repo_url = validate_repo_url(
                raw_repo_url,
                allow_local_repos=allow_local,
                allowed_repo_hosts=allowed_hosts,
            )
            base_sha = validate_sha(body.get("base_sha", ""), "base_sha")
            head_sha = validate_sha(body.get("head_sha", ""), "head_sha")
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return

        pr_number = body.get("pr_number")
        if pr_number is not None:
            if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
                self._send_json(400, {"error": "pr_number must be a positive integer or null"})
                return

        pr_title = body.get("pr_title", "")
        if pr_title is None:
            pr_title = ""
        if not isinstance(pr_title, str):
            self._send_json(400, {"error": "pr_title must be a string"})
            return
        if len(pr_title) > MAX_PR_TITLE_CHARS:
            self._send_json(400, {"error": f"pr_title exceeds {MAX_PR_TITLE_CHARS} character limit"})
            return

        patch_text = body.get("patch_text", "")
        if patch_text is None:
            patch_text = ""
        if not isinstance(patch_text, str):
            self._send_json(400, {"error": "patch_text must be a string"})
            return
        if patch_text and len(patch_text.encode("utf-8", errors="replace")) > MAX_PATCH_BYTES:
            self._send_json(413, {"error": f"patch_text exceeds {MAX_PATCH_BYTES} byte limit"})
            return
        if patch_text:
            try:
                reject_unsafe_patch_text(patch_text)
            except ValueError as exc:
                self._send_json(400, {"error": self.server.redact_text(str(exc))})
                return

        if "suites" not in body:
            suites = list(SUPPORTED_SUITES)
        else:
            raw_suites = body["suites"]
            if (
                not isinstance(raw_suites, list)
                or not raw_suites
                or not all(isinstance(s, str) for s in raw_suites)
            ):
                self._send_json(
                    400,
                    {
                        "error": "suites must be a non-empty list of strings",
                        "supported_suites": list(SUPPORTED_SUITES),
                    },
                )
                return
            unsupported = [s for s in raw_suites if s not in SUPPORTED_SUITES]
            if unsupported:
                self._send_json(
                    400,
                    {
                        "error": f"Unsupported suite(s): {', '.join(unsupported)}",
                        "supported_suites": list(SUPPORTED_SUITES),
                    },
                )
                return
            suites = list(dict.fromkeys(raw_suites))

        if "rag_top_k" not in body or body["rag_top_k"] is None:
            rag_top_k = max(1, min(self.server.config.rag_top_k, 20))
        else:
            raw_top_k = body["rag_top_k"]
            if isinstance(raw_top_k, bool) or not isinstance(raw_top_k, int) or raw_top_k <= 0:
                self._send_json(400, {"error": "rag_top_k must be a positive integer"})
                return
            rag_top_k = max(1, min(raw_top_k, 20))

        want_static = "static" in suites
        want_rag = "rag" in suites

        if want_rag:
            rag_state = self.server.rag_engine.state
            if rag_state != "ready":
                self._send_json(
                    503,
                    {
                        "error": "RAG index is not ready",
                        "state": rag_state,
                    },
                )
                return

        pr_meta: dict[str, Any] = {"title": pr_title}
        if pr_number is not None:
            pr_meta["number"] = pr_number

        patch_applied = False
        effective_head = head_sha
        try:
            with self.server.git_manager.clone_lock(timeout_s=ANALYZE_CLONE_LOCK_TIMEOUT_S):
                repo_path = self.server.git_manager.sync_and_checkout(
                    repo_url,
                    base_sha,
                    head_sha,
                    pr_number=pr_number,
                )
                try:
                    if patch_text:
                        apply_proc = apply_patch_index(repo_path, patch_text, timeout_s=60.0)
                        if apply_proc.returncode != 0:
                            detail = (apply_proc.stderr or apply_proc.stdout or "").strip()[:500]
                            raise ValueError(f"patch_text failed to apply cleanly: {detail}")
                        run_git(
                            [
                                "-c",
                                "user.name=bitcoin-audit-worker",
                                "-c",
                                "user.email=worker@local",
                                "commit",
                                "--no-gpg-sign",
                                "--no-verify",
                                "--allow-empty",
                                "-m",
                                "analyze-patch",
                            ],
                            cwd=repo_path,
                            timeout_s=60.0,
                        )
                        effective_head = (
                            run_git(["rev-parse", "HEAD"], cwd=repo_path, timeout_s=30.0)
                            .stdout.strip()
                            .lower()
                        )
                        patch_applied = True
                    diff_names_proc = run_git(
                        ["diff", "--name-only", f"{base_sha}..{effective_head}"],
                        cwd=repo_path,
                        timeout_s=30.0,
                        check=False,
                    )
                    if diff_names_proc.returncode == 0:
                        changed_count = sum(
                            1 for ln in (diff_names_proc.stdout or "").splitlines() if ln.strip()
                        )
                        if changed_count > MAX_ANALYZE_DIFF_FILES:
                            raise ValueError(
                                f"Diff modifies {changed_count} files, exceeding limit of {MAX_ANALYZE_DIFF_FILES}"
                            )
                    static_result = self.server.static_analyzer.analyze(
                        repo_path,
                        base_sha,
                        effective_head,
                        pr_meta=pr_meta,
                    )
                finally:
                    if patch_text:
                        try:
                            index_lock = repo_path / ".git" / "index.lock"
                            if index_lock.exists():
                                index_lock.unlink(missing_ok=True)
                        except OSError:
                            pass
                        if hasattr(self.server.git_manager, "_clean_stale_locks"):
                            try:
                                self.server.git_manager._clean_stale_locks()
                            except OSError:
                                pass
                        run_git(
                            ["reset", "--hard", head_sha],
                            cwd=repo_path,
                            timeout_s=60.0,
                            check=False,
                        )
                        run_git(
                            ["clean", "-ffdx"],
                            cwd=repo_path,
                            timeout_s=60.0,
                            check=False,
                        )
        except ValueError as exc:
            self._send_json(400, {"error": self.server.redact_text(str(exc))})
            return
        except GitCloneBusyError:
            self._send_json(
                503,
                {
                    "error": "Worker git clone/sync in progress; retry shortly.",
                    "status": "busy",
                    "retryable": True,
                },
            )
            return
        except GitSyncError as exc:
            self._send_json(502, {"error": self.server.redact_text(str(exc))})
            return
        except Exception as exc:
            secrets = self.server.collect_secrets()
            redacted_err = self.server.redact_text(f"Static analysis failed: {exc}")
            self.server.webhook_notifier.notify_error(
                category="http_500",
                summary="POST /v1/analyze static analysis returned HTTP 500",
                details=redacted_err,
                dedup_key="http_500:/v1/analyze:static",
                extra_secrets=secrets,
            )
            self._send_json(500, {"error": redacted_err})
            return

        rag_result: dict[str, Any] | None = None
        if want_rag:
            try:
                rag_result = self.server.rag_engine.search_for_functions(
                    static_result.get("changed_functions", []),
                    base_sha=base_sha,
                    head_sha=effective_head,
                    top_k=rag_top_k,
                )
            except RagNotReadyError as exc:
                self._send_json(503, {"error": "RAG index is not ready", "state": exc.state})
                return
            except Exception as exc:
                secrets = self.server.collect_secrets()
                redacted_err = self.server.redact_text(f"RAG search failed: {exc}")
                self.server.webhook_notifier.notify_error(
                    category="http_500",
                    summary="POST /v1/analyze RAG search returned HTTP 500",
                    details=redacted_err,
                    dedup_key="http_500:/v1/analyze:rag",
                    extra_secrets=secrets,
                )
                self._send_json(500, {"error": redacted_err})
                return

        warnings: list[str] = []
        if want_static and isinstance(static_result.get("warnings"), list):
            warnings.extend(str(w) for w in static_result["warnings"])

        response = {
            "schema_version": "1.0",
            "elapsed_s": round(time.monotonic() - started, 4),
            "patch_applied": patch_applied,
            "static": static_result if want_static else None,
            "rag": rag_result if want_rag else None,
            "warnings": warnings,
        }
        self._send_json(200, response)


def build_server(
    config: WorkerConfig,
    *,
    git_manager: GitCloneManager | None = None,
    static_analyzer: StaticAnalyzer | None = None,
    rag_engine: RagEngine | None = None,
    dynamic_manager: DynamicJobManager | None = None,
    webhook_notifier: WorkerWebhookNotifier | None = None,
    log_buffer: WorkerLogRingBuffer | None = None,
    start_rag: bool = True,
    async_rag_start: bool = True,
    start_dynamic_warmup: bool = False,
) -> WorkerHTTPServer:
    """Construct WorkerHTTPServer and optionally initialize background RAG/dynamic warmup."""
    def _secrets_provider() -> tuple[str, ...]:
        secrets: list[str] = []
        tok = load_auth_token(api_key=config.api_key, token_file=config.token_file)
        if tok:
            secrets.append(tok)
        if config.api_key and config.api_key not in secrets:
            secrets.append(config.api_key)
        if config.webhook_url and config.webhook_url not in secrets:
            secrets.append(config.webhook_url)
        return tuple(secrets)

    if log_buffer is not None:
        log_buffer.set_redactor(lambda text: _redact_text(text, extra_secrets=_secrets_provider()))

    notifier = webhook_notifier or WorkerWebhookNotifier(
        config.webhook_url,
        timeout_s=config.webhook_timeout_s,
        extra_secrets=(config.api_key,) if config.api_key else (),
        secrets_provider=_secrets_provider,
    )
    gm = git_manager or GitCloneManager(
        config.clone_dir,
        default_repo_url=config.default_repo_url,
        allow_local_repos=config.allow_local_repos,
        allowed_repo_hosts=config.allowed_repo_hosts or None,
    )
    sa = static_analyzer or StaticAnalyzer()
    re_engine = rag_engine or RagEngine(
        config.rag_index_dir,
        bugs_jsonl_path=config.bugs_jsonl_path,
        embedder_name=config.embedder_name,
        triage_min_confidence=config.triage_min_confidence,
        on_error_cb=lambda summary, details: notifier.notify_error(
            category="rag_error",
            summary=summary,
            details=details,
            dedup_key=f"rag:{summary}",
        ),
    )
    if start_rag:
        re_engine.start(async_=async_rag_start)

    dm = dynamic_manager or DynamicJobManager(
        config.to_dynamic_config(),
        gm,
        static_analyzer=sa,
        webhook_notifier=notifier,
        log_buffer=log_buffer,
    )
    if start_dynamic_warmup and config.dynamic_enabled:
        try:
            dm.start_warmup(async_=True, initial_delay_s=config.startup_warmup_delay_s)
        except (DynamicDisabledError, DynamicConflictError):
            pass

    return WorkerHTTPServer(
        (config.host, config.port),
        WorkerRequestHandler,
        config=config,
        git_manager=gm,
        static_analyzer=sa,
        rag_engine=re_engine,
        dynamic_manager=dm,
        webhook_notifier=notifier,
    )


def serve_until_stopped(
    server: WorkerHTTPServer,
    *,
    stop_event: threading.Event | None = None,
    install_signals: bool = True,
) -> None:
    """Run server.serve_forever() in a worker thread with lock-free signal shutdown."""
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
        name="worker-http-server",
        daemon=True,
    )
    serve_thread.start()
    try:
        while serve_thread.is_alive():
            if signaled or (stop_event is not None and stop_event.is_set()):
                break
            time.sleep(0.1)
    finally:
        # Stop accepting new HTTP requests BEFORE tearing down dynamic workers and webhooks.
        try:
            server.shutdown()
        finally:
            server.server_close()
            serve_thread.join(timeout=5.0)
        if hasattr(server, "dynamic_manager") and server.dynamic_manager is not None:
            server.dynamic_manager.shutdown()
        if hasattr(server, "webhook_notifier") and server.webhook_notifier is not None:
            server.webhook_notifier.shutdown()
        for sig, prev in installed_handlers:
            signal.signal(sig, prev)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid integer env %s=%r; falling back to %d", name, raw, default)
        return default


def _env_opt_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid integer env %s=%r; ignoring override", name, raw)
        return None


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        logger.warning("Invalid float env %s=%r; falling back to %s", name, raw, default)
        return default
    if not math.isfinite(val):
        logger.warning("Non-finite float env %s=%r; falling back to %s", name, raw, default)
        return default
    return val


def _finite_float_or(value: float, default: float) -> float:
    try:
        val = float(value)
    except (TypeError, ValueError):
        return default
    return val if math.isfinite(val) else default


def _parse_allowed_hosts(raw: str) -> tuple[str, ...]:
    hosts: list[str] = []
    for part in (raw or "").split(","):
        cleaned = part.strip().rstrip(".").lower()
        if cleaned and cleaned not in hosts:
            hosts.append(cleaned)
    return tuple(hosts)


def parse_args(argv: Sequence[str] | None = None) -> WorkerConfig:
    parser = argparse.ArgumentParser(
        prog="bitcoin-audit-worker",
        description="Secret-less static AST and historical bug RAG companion worker",
    )
    parser.add_argument(
        "-V",
        "--version",
        action=SingleLineVersionAction,
        version_factory=lambda: format_version_banner("bitcoin-audit-worker"),
    )
    parser.add_argument("--host", default=os.environ.get("WORKER_HOST", DEFAULT_HOST))
    parser.add_argument(
        "--port",
        type=int,
        default=_env_int("WORKER_PORT", DEFAULT_PORT),
    )
    parser.add_argument(
        "--auth-mode",
        choices=("bearer", "proxy"),
        default=os.environ.get("WORKER_AUTH_MODE", "bearer").strip().lower() or "bearer",
    )
    parser.add_argument("--api-key", default=os.environ.get("WORKER_API_KEY", ""))
    parser.add_argument("--token-file", default=os.environ.get("WORKER_TOKEN_FILE", ""))
    parser.add_argument("--gateway-ip", default=os.environ.get("STARTOS_GATEWAY_IP", ""))
    parser.add_argument(
        "--clone-dir",
        default=os.environ.get("WORKER_CLONE_DIR", DEFAULT_CLONE_DIR),
    )
    parser.add_argument(
        "--rag-index-dir",
        default=os.environ.get("WORKER_RAG_INDEX_DIR", DEFAULT_RAG_INDEX_DIR),
    )
    parser.add_argument("--bugs-jsonl", default=os.environ.get("WORKER_BUGS_JSONL", ""))
    parser.add_argument(
        "--embedder",
        default=os.environ.get("WORKER_EMBEDDER", DEFAULT_EMBEDDER),
    )
    parser.add_argument(
        "--default-repo-url",
        default=os.environ.get("WORKER_DEFAULT_REPO_URL", DEFAULT_REPO_URL),
    )
    parser.add_argument(
        "--allowed-repo-hosts",
        default=os.environ.get("WORKER_ALLOWED_REPO_HOSTS", ""),
    )
    parser.add_argument(
        "--rag-top-k",
        type=int,
        default=_env_int("WORKER_RAG_TOP_K", DEFAULT_RAG_TOP_K),
    )
    parser.add_argument(
        "--triage-min-confidence",
        type=float,
        default=_env_float("WORKER_TRIAGE_MIN_CONFIDENCE", DEFAULT_TRIAGE_MIN_CONFIDENCE),
    )
    parser.add_argument(
        "--allow-local-repos",
        action="store_true",
        default=_env_bool("WORKER_ALLOW_LOCAL_REPOS", False),
    )
    parser.add_argument(
        "--dynamic-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_DYNAMIC_ENABLED", True),
    )
    parser.add_argument(
        "--worktree-dir",
        default=os.environ.get("WORKER_WORKTREE_DIR", "/data/worktrees/dynamic"),
    )
    parser.add_argument(
        "--build-dir",
        default=os.environ.get("WORKER_BUILD_DIR", "/data/build"),
    )
    parser.add_argument(
        "--fuzz-build-dir",
        default=os.environ.get("WORKER_FUZZ_BUILD_DIR", "/data/build-fuzz"),
    )
    parser.add_argument(
        "--ccache-dir",
        default=os.environ.get("WORKER_CCACHE_DIR", "/data/ccache"),
    )
    parser.add_argument(
        "--fuzz-corpora-dir",
        default=os.environ.get("WORKER_FUZZ_CORPORA_DIR", "/data/fuzz_corpora"),
    )
    parser.add_argument(
        "--tmp-dir",
        default=os.environ.get("WORKER_TMP_DIR", "/data/tmp"),
    )
    parser.add_argument(
        "--tsan-build-dir",
        default=os.environ.get("WORKER_TSAN_BUILD_DIR", "/data/build-tsan"),
    )
    parser.add_argument(
        "--tsan-libcxx-dir",
        default=os.environ.get("WORKER_TSAN_LIBCXX_DIR", "/opt/tsan-libcxx"),
    )
    parser.add_argument(
        "--nowallet-build-dir",
        default=os.environ.get("WORKER_NOWALLET_BUILD_DIR", "/data/build-nowallet"),
    )
    parser.add_argument(
        "--gcc-build-dir",
        default=os.environ.get("WORKER_GCC_BUILD_DIR", "/data/build-gcc"),
    )
    parser.add_argument(
        "--fuzz-nosan-build-dir",
        default=os.environ.get("WORKER_FUZZ_NOSAN_BUILD_DIR", "/data/build-fuzz-nosan"),
    )
    parser.add_argument(
        "--valgrind-build-dir",
        default=os.environ.get("WORKER_VALGRIND_BUILD_DIR", "/data/build-valgrind"),
    )
    parser.add_argument(
        "--cov-build-dir",
        default=os.environ.get("WORKER_COV_BUILD_DIR", "/data/build-cov"),
    )
    parser.add_argument(
        "--fuzz-discovered-dir",
        default=os.environ.get("WORKER_FUZZ_DISCOVERED_DIR", "/data/fuzz_discovered"),
    )
    parser.add_argument(
        "--fuzz-crashes-dir",
        default=os.environ.get("WORKER_FUZZ_CRASHES_DIR", "/data/fuzz_crashes"),
    )
    parser.add_argument(
        "--mutation-dir",
        default=os.environ.get("WORKER_MUTATION_DIR", "/data/mutation"),
    )
    parser.add_argument(
        "--build-jobs",
        type=int,
        default=_env_int("WORKER_BUILD_JOBS", 8),
    )
    parser.add_argument(
        "--link-jobs",
        type=int,
        default=_env_int("WORKER_LINK_JOBS", 2),
    )
    parser.add_argument(
        "--ccache-max-gb",
        type=int,
        default=_env_int("WORKER_CCACHE_MAX_GB", 80),
    )
    parser.add_argument(
        "--ctest-jobs",
        type=int,
        default=_env_int("WORKER_CTEST_JOBS", 8),
    )
    parser.add_argument(
        "--unit-runs",
        type=int,
        default=_env_int("WORKER_UNIT_RUNS", 5),
    )
    parser.add_argument(
        "--functional-jobs",
        type=int,
        default=_env_int("WORKER_FUNCTIONAL_JOBS", 6),
    )
    parser.add_argument(
        "--flake-runs",
        type=int,
        default=_env_int("WORKER_FLAKE_RUNS", 10),
    )
    parser.add_argument(
        "--flake-jobs",
        type=int,
        default=_env_opt_int("WORKER_FLAKE_JOBS"),
    )
    parser.add_argument(
        "--fuzz-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_FUZZ_ENABLED", True),
    )
    parser.add_argument(
        "--fuzz-jobs",
        type=int,
        default=_env_int("WORKER_FUZZ_JOBS", 2),
    )
    parser.add_argument(
        "--fuzz-rss-limit-mb",
        type=int,
        default=_env_int("WORKER_FUZZ_RSS_LIMIT_MB", 4096),
    )
    parser.add_argument(
        "--fuzz-seconds",
        type=int,
        default=_env_int("WORKER_FUZZ_SECONDS", 180),
    )
    parser.add_argument(
        "--fuzz-deep-seconds",
        type=int,
        default=_env_int("WORKER_FUZZ_DEEP_SECONDS", 300),
    )
    parser.add_argument(
        "--functional-scope",
        choices=("candidate", "full"),
        default=(os.environ.get("WORKER_FUNCTIONAL_SCOPE", "candidate").strip().lower() or "candidate"),
    )
    parser.add_argument(
        "--valgrind-new-seeds-only",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_VALGRIND_NEW_SEEDS_ONLY", True),
    )
    parser.add_argument(
        "--dynamic-timeout-s",
        type=float,
        default=_env_float("WORKER_DYNAMIC_TIMEOUT_S", 3600.0),
    )
    parser.add_argument(
        "--timeout-scale",
        type=float,
        default=_env_float("WORKER_TIMEOUT_SCALE", 1.0),
    )
    parser.add_argument(
        "--mutation-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_MUTATION_ENABLED", True),
    )
    parser.add_argument(
        "--tsan-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_TSAN_ENABLED", False),
    )
    parser.add_argument(
        "--tsan-ctest-jobs",
        type=int,
        default=_env_int("WORKER_TSAN_CTEST_JOBS", 2),
    )
    parser.add_argument(
        "--tsan-functional-jobs",
        type=int,
        default=_env_int("WORKER_TSAN_FUNCTIONAL_JOBS", 1),
    )
    parser.add_argument(
        "--clang-tidy-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_CLANG_TIDY_ENABLED", True),
    )
    parser.add_argument(
        "--alt-macro-probes-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_ALT_MACRO_PROBES_ENABLED", True),
    )
    parser.add_argument(
        "--compile-matrix-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_COMPILE_MATRIX_ENABLED", False),
    )
    parser.add_argument(
        "--valgrind-fuzz-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_VALGRIND_FUZZ_ENABLED", True),
    )
    parser.add_argument(
        "--fuzz-coverage-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_FUZZ_COVERAGE_ENABLED", True),
    )
    parser.add_argument(
        "--idle-fuzz-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_IDLE_FUZZ_ENABLED", True),
    )
    parser.add_argument(
        "--repro-verify-enabled",
        action=argparse.BooleanOptionalAction,
        default=_env_bool("WORKER_REPRO_VERIFY_ENABLED", True),
    )
    parser.add_argument(
        "--max-worker-ram-gb",
        type=int,
        default=_env_int("WORKER_MAX_RAM_GB", 28),
    )
    parser.add_argument(
        "--min-host-free-ram-gb",
        type=int,
        default=_env_int("WORKER_MIN_HOST_FREE_RAM_GB", 12),
    )
    parser.add_argument(
        "--startup-warmup-delay-s",
        type=float,
        default=_env_float("WORKER_STARTUP_WARMUP_DELAY_S", 30.0),
    )
    parser.add_argument(
        "--webhook-url",
        default=os.environ.get("WORKER_WEBHOOK_URL", ""),
    )
    parser.add_argument(
        "--webhook-timeout-s",
        type=float,
        default=_env_float("WORKER_WEBHOOK_TIMEOUT_S", 10.0),
    )
    ns = parser.parse_args(list(argv) if argv is not None else None)
    return WorkerConfig(
        host=ns.host,
        port=ns.port,
        auth_mode=ns.auth_mode,
        api_key=ns.api_key,
        token_file=Path(ns.token_file) if ns.token_file else None,
        gateway_ip=ns.gateway_ip,
        clone_dir=Path(ns.clone_dir),
        rag_index_dir=Path(ns.rag_index_dir),
        bugs_jsonl_path=Path(ns.bugs_jsonl) if ns.bugs_jsonl else None,
        embedder_name=ns.embedder,
        default_repo_url=ns.default_repo_url,
        rag_top_k=max(1, min(ns.rag_top_k, 20)),
        triage_min_confidence=_finite_float_or(ns.triage_min_confidence, DEFAULT_TRIAGE_MIN_CONFIDENCE),
        allow_local_repos=bool(ns.allow_local_repos),
        dynamic_enabled=bool(ns.dynamic_enabled),
        worktree_dir=Path(ns.worktree_dir),
        build_dir=Path(ns.build_dir),
        fuzz_build_dir=Path(ns.fuzz_build_dir),
        ccache_dir=Path(ns.ccache_dir),
        fuzz_corpora_dir=Path(ns.fuzz_corpora_dir),
        tmp_dir=Path(ns.tmp_dir),
        tsan_build_dir=Path(ns.tsan_build_dir),
        tsan_libcxx_dir=Path(ns.tsan_libcxx_dir),
        nowallet_build_dir=Path(ns.nowallet_build_dir),
        gcc_build_dir=Path(ns.gcc_build_dir),
        fuzz_nosan_build_dir=Path(ns.fuzz_nosan_build_dir),
        valgrind_build_dir=Path(ns.valgrind_build_dir),
        cov_build_dir=Path(ns.cov_build_dir),
        fuzz_discovered_dir=Path(ns.fuzz_discovered_dir),
        fuzz_crashes_dir=Path(ns.fuzz_crashes_dir),
        mutation_dir=Path(ns.mutation_dir),
        ccache_max_gb=max(1, ns.ccache_max_gb),
        build_jobs=max(1, ns.build_jobs),
        link_jobs=max(1, ns.link_jobs),
        ctest_jobs=max(1, ns.ctest_jobs),
        unit_runs=max(1, ns.unit_runs),
        functional_jobs=max(1, ns.functional_jobs),
        flake_runs=max(1, ns.flake_runs),
        flake_jobs=max(1, ns.flake_jobs) if ns.flake_jobs is not None else None,
        fuzz_enabled=bool(ns.fuzz_enabled),
        fuzz_jobs=max(1, ns.fuzz_jobs),
        fuzz_rss_limit_mb=max(512, ns.fuzz_rss_limit_mb),
        fuzz_seconds=max(5, ns.fuzz_seconds),
        fuzz_deep_seconds=max(5, ns.fuzz_deep_seconds),
        functional_scope=ns.functional_scope,
        valgrind_new_seeds_only=bool(ns.valgrind_new_seeds_only),
        dynamic_timeout_s=max(60.0, _finite_float_or(ns.dynamic_timeout_s, 3600.0)),
        timeout_scale=max(
            MIN_TIMEOUT_SCALE,
            min(MAX_TIMEOUT_SCALE, _finite_float_or(ns.timeout_scale, 1.0)),
        ),
        mutation_enabled=bool(ns.mutation_enabled),
        tsan_enabled=bool(ns.tsan_enabled),
        tsan_ctest_jobs=max(1, min(16, ns.tsan_ctest_jobs)),
        tsan_functional_jobs=max(1, min(8, ns.tsan_functional_jobs)),
        clang_tidy_enabled=bool(ns.clang_tidy_enabled),
        alt_macro_probes_enabled=bool(ns.alt_macro_probes_enabled),
        compile_matrix_enabled=bool(ns.compile_matrix_enabled),
        valgrind_fuzz_enabled=bool(ns.valgrind_fuzz_enabled),
        fuzz_coverage_enabled=bool(ns.fuzz_coverage_enabled),
        idle_fuzz_enabled=bool(ns.idle_fuzz_enabled),
        repro_verify_enabled=bool(ns.repro_verify_enabled),
        max_worker_ram_gb=max(0, min(512, ns.max_worker_ram_gb)),
        min_host_free_ram_gb=max(0, min(256, ns.min_host_free_ram_gb)),
        startup_warmup_delay_s=max(0.0, min(600.0, _finite_float_or(ns.startup_warmup_delay_s, 30.0))),
        webhook_url=str(ns.webhook_url or "").strip(),
        webhook_timeout_s=max(1.0, min(30.0, _finite_float_or(ns.webhook_timeout_s, 10.0))),
        allowed_repo_hosts=_parse_allowed_hosts(ns.allowed_repo_hosts),
    )


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    log_buffer = WorkerLogRingBuffer()
    log_buffer.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    logging.getLogger().addHandler(log_buffer)
    config = parse_args(argv)
    # Strip secrets from process environment immediately after loading into WorkerConfig
    # so they cannot leak into child processes or os.environ inspections.
    os.environ.pop("WORKER_API_KEY", None)
    os.environ.pop("WORKER_WEBHOOK_URL", None)
    server = build_server(
        config,
        start_rag=True,
        async_rag_start=True,
        start_dynamic_warmup=config.dynamic_enabled,
        log_buffer=log_buffer,
    )
    logger.info(
        "Listening on %s:%d (build=%s, auth_mode=%s, embedder=%s)",
        config.host,
        config.port,
        format_build_info(),
        config.auth_mode,
        config.embedder_name,
    )
    try:
        serve_until_stopped(server)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
