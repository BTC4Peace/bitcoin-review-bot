"""HTTP JSON API server for the secret-less bitcoin-audit-worker."""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from bitcoin_audit_worker import __version__
from bitcoin_audit_worker.git_sync import (
    GitCloneManager,
    GitSyncError,
    validate_repo_url,
    validate_sha,
)
from bitcoin_audit_worker.rag_engine import (
    DEFAULT_EMBEDDER,
    DEFAULT_TRIAGE_MIN_CONFIDENCE,
    RagEngine,
    RagNotReadyError,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer

MAX_REQUEST_BYTES = 65_536
SUPPORTED_SUITES = ("static", "rag")
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8787
DEFAULT_CLONE_DIR = "/data/clone"
DEFAULT_RAG_INDEX_DIR = "/data/rag_index"
DEFAULT_REPO_URL = "https://github.com/bitcoin/bitcoin.git"
DEFAULT_RAG_TOP_K = 5

logger = logging.getLogger("bitcoin_audit_worker")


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


def load_auth_token(*, api_key: str = "", token_file: Path | str | None = None) -> str:
    """Load Bearer token from explicit api_key or token_file (JSON or plain text)."""
    direct = (api_key or "").strip()
    if direct:
        return direct
    if not token_file:
        return ""
    path = Path(token_file)
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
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


def redact_secret(text: str, token: str) -> str:
    """Redact any occurrence of the configured auth token from text."""
    if not text or not token:
        return text
    return text.replace(token, "[REDACTED]")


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


class WorkerHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server holding shared git, static, and RAG components."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        *,
        config: WorkerConfig,
        git_manager: GitCloneManager,
        static_analyzer: StaticAnalyzer,
        rag_engine: RagEngine,
    ) -> None:
        self.config = config
        self.git_manager = git_manager
        self.static_analyzer = static_analyzer
        self.rag_engine = rag_engine
        self.trusted_proxy_ips = self._build_trusted_ips(config.gateway_ip)
        super().__init__(server_address, RequestHandlerClass)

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

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = format % args if args else format
        token = self.server.current_auth_token()
        logger.info("%s - %s", self.address_string(), redact_secret(msg, token))

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = (json.dumps(payload) + "\n").encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        expected = self.server.current_auth_token()
        mode = self.server.config.auth_mode.lower()
        client_ip = normalize_ip(self.client_address[0] if self.client_address else "")

        if mode == "proxy":
            if client_ip in self.server.trusted_proxy_ips:
                return True
        elif mode != "bearer":
            # Unknown auth mode fails closed.
            self._send_json(401, {"error": "unauthorized"})
            return False

        if not expected:
            self._send_json(401, {"error": "unauthorized"})
            return False

        auth_header = (self.headers.get("Authorization") or "").strip()
        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            self._send_json(401, {"error": "unauthorized"})
            return False

        provided = parts[1].strip()
        if not provided or not hmac.compare_digest(
            provided.encode("utf-8"),
            expected.encode("utf-8"),
        ):
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _read_bounded_body(self, *, allow_empty: bool = False) -> tuple[bytes | None, int | None, dict[str, Any] | None]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            if allow_empty:
                return b"", None, None
            return None, 400, {"error": "Missing Content-Length header"}
        try:
            content_length = int(raw_len.strip())
        except ValueError:
            return None, 400, {"error": "Invalid Content-Length header"}
        if content_length < 0:
            return None, 400, {"error": "Invalid Content-Length header"}
        if content_length > MAX_REQUEST_BYTES:
            return None, 413, {"error": f"Request body exceeds {MAX_REQUEST_BYTES} byte limit"}
        if content_length == 0:
            return b"", None, None

        raw = self.rfile.read(min(content_length, MAX_REQUEST_BYTES + 1))
        if len(raw) > MAX_REQUEST_BYTES:
            return None, 413, {"error": f"Request body exceeds {MAX_REQUEST_BYTES} byte limit"}
        return raw, None, None

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_auth():
            return
        path = self.path.split("?", 1)[0]
        if path != "/v1/health":
            self._send_json(404, {"error": "not found"})
            return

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

        payload = {
            "status": overall_status,
            "ready": ready,
            "version": __version__,
            "suites_available": list(SUPPORTED_SUITES),
            "rag": rag_status,
            "clone": {
                "present": self.server.git_manager.has_clone(),
            },
        }
        self._send_json(code, payload)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_auth():
            return
        path = self.path.split("?", 1)[0]
        if path == "/v1/analyze":
            self._handle_analyze()
            return
        if path == "/v1/reindex":
            self._handle_reindex()
            return
        self._send_json(404, {"error": "not found"})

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
        if state == "ready":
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

        allow_local = self.server.config.allow_local_repos
        raw_repo_url = body.get("repo_url")
        if raw_repo_url is None:
            raw_repo_url = self.server.config.default_repo_url
        try:
            repo_url = validate_repo_url(raw_repo_url, allow_local_repos=allow_local)
            base_sha = validate_sha(body.get("base_sha", ""), "base_sha")
            head_sha = validate_sha(body.get("head_sha", ""), "head_sha")
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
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

        token = self.server.current_auth_token()
        pr_meta: dict[str, Any] = {"title": pr_title}
        if pr_number is not None:
            pr_meta["number"] = pr_number

        try:
            with self.server.git_manager.clone_lock():
                repo_path = self.server.git_manager.sync_and_checkout(
                    repo_url,
                    base_sha,
                    head_sha,
                    pr_number=pr_number,
                )
                static_result = self.server.static_analyzer.analyze(
                    repo_path,
                    base_sha,
                    head_sha,
                    pr_meta=pr_meta,
                )
        except ValueError as exc:
            self._send_json(400, {"error": redact_secret(str(exc), token)})
            return
        except GitSyncError as exc:
            self._send_json(502, {"error": redact_secret(str(exc), token)})
            return
        except Exception as exc:
            self._send_json(500, {"error": redact_secret(f"Static analysis failed: {exc}", token)})
            return

        rag_result: dict[str, Any] | None = None
        if want_rag:
            try:
                rag_result = self.server.rag_engine.search_for_functions(
                    static_result.get("changed_functions", []),
                    base_sha=base_sha,
                    head_sha=head_sha,
                    top_k=rag_top_k,
                )
            except RagNotReadyError as exc:
                self._send_json(503, {"error": "RAG index is not ready", "state": exc.state})
                return
            except Exception as exc:
                self._send_json(500, {"error": redact_secret(f"RAG search failed: {exc}", token)})
                return

        warnings: list[str] = []
        if want_static and isinstance(static_result.get("warnings"), list):
            warnings.extend(str(w) for w in static_result["warnings"])

        response = {
            "schema_version": "1.0",
            "elapsed_s": round(time.monotonic() - started, 4),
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
    start_rag: bool = True,
    async_rag_start: bool = True,
) -> WorkerHTTPServer:
    """Construct WorkerHTTPServer and optionally initialize background RAG indexing."""
    gm = git_manager or GitCloneManager(
        config.clone_dir,
        default_repo_url=config.default_repo_url,
        allow_local_repos=config.allow_local_repos,
    )
    sa = static_analyzer or StaticAnalyzer()
    re_engine = rag_engine or RagEngine(
        config.rag_index_dir,
        bugs_jsonl_path=config.bugs_jsonl_path,
        embedder_name=config.embedder_name,
        triage_min_confidence=config.triage_min_confidence,
    )
    if start_rag:
        re_engine.start(async_=async_rag_start)

    return WorkerHTTPServer(
        (config.host, config.port),
        WorkerRequestHandler,
        config=config,
        git_manager=gm,
        static_analyzer=sa,
        rag_engine=re_engine,
    )


def serve_until_stopped(
    server: WorkerHTTPServer,
    *,
    stop_event: threading.Event | None = None,
    install_signals: bool = True,
) -> None:
    """Run server.serve_forever() in a worker thread with lock-free signal shutdown."""
    signaled = False
    installed_handlers: list[tuple[int, object]] = []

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
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=5.0)
        for sig, prev in installed_handlers:
            signal.signal(sig, prev)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def parse_args(argv: Sequence[str] | None = None) -> WorkerConfig:
    parser = argparse.ArgumentParser(
        prog="bitcoin-audit-worker",
        description="Secret-less static AST and historical bug RAG companion worker",
    )
    parser.add_argument("--host", default=os.environ.get("WORKER_HOST", DEFAULT_HOST))
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("WORKER_PORT", str(DEFAULT_PORT))),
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
        "--rag-top-k",
        type=int,
        default=int(os.environ.get("WORKER_RAG_TOP_K", str(DEFAULT_RAG_TOP_K))),
    )
    parser.add_argument(
        "--triage-min-confidence",
        type=float,
        default=float(
            os.environ.get(
                "WORKER_TRIAGE_MIN_CONFIDENCE",
                str(DEFAULT_TRIAGE_MIN_CONFIDENCE),
            )
        ),
    )
    parser.add_argument(
        "--allow-local-repos",
        action="store_true",
        default=_env_bool("WORKER_ALLOW_LOCAL_REPOS", False),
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
        triage_min_confidence=ns.triage_min_confidence,
        allow_local_repos=bool(ns.allow_local_repos),
    )


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    config = parse_args(argv)
    server = build_server(config, start_rag=True, async_rag_start=True)
    logger.info(
        "Listening on %s:%d (auth_mode=%s, embedder=%s)",
        config.host,
        config.port,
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
