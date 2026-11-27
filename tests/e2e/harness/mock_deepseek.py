"""HTTPS Mock DeepSeek / OpenAI-compatible Chat Completions server + 302 redirect trap."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .certs import CertBundle, build_server_ssl_context


@dataclass
class RecordedChatRequest:
    path: str
    headers: dict[str, str]
    body_json: dict[str, Any]
    raw_body: str


@dataclass
class DeepSeekTurn:
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    content: str = (
        "1. **Summary**\nAudit A completed.\n\n"
        "2. **Consensus & Validation**\nNone.\n\n"
        "3. **Security, P2P & DoS**\nNone.\n\n"
        "4. **Concurrency & Locking**\nNone.\n\n"
        "5. **Code Quality & Test Coverage**\nOK.\n\n"
        "6. **Post-Merge Audit Verdict & Lines to Double-Check**\nLow risk.\n"
        "Triage: routine"
    )
    reasoning_content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, Any] = field(
        default_factory=lambda: {
            "prompt_tokens": 1000,
            "prompt_tokens_details": {"cached_tokens": 200},
            "completion_tokens": 180,
            "completion_tokens_details": {"reasoning_tokens": 40},
            "total_tokens": 1180,
        }
    )
    raw_body: str | None = None
    sleep_s: float = 0.0
    model: str = "deepseek-reasoner"

    def to_chat_response(self, idx: int) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant"}
        if self.tool_calls:
            formatted_calls = []
            for i, tc in enumerate(self.tool_calls):
                args = tc.get("arguments", {})
                if not isinstance(args, str):
                    args = json.dumps(args)
                formatted_calls.append(
                    {
                        "id": tc.get("id", f"call_{idx}_{i}"),
                        "type": "function",
                        "function": {"name": tc["name"], "arguments": args},
                    }
                )
            msg["tool_calls"] = formatted_calls
            msg["content"] = self.content if self.content_with_tools else ""
        else:
            msg["content"] = self.content
        if self.reasoning_content:
            msg["reasoning_content"] = self.reasoning_content
        return {
            "id": f"chatcmpl-{idx}",
            "object": "chat.completion",
            "model": self.model,
            "choices": [
                {
                    "index": 0,
                    "message": msg,
                    "finish_reason": "tool_calls" if self.tool_calls else "stop",
                }
            ],
            "usage": self.usage,
        }

    content_with_tools: bool = False


class MockDeepSeekState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.turns: list[DeepSeekTurn] = []
        self.default_turn = DeepSeekTurn()
        self.requests: list[RecordedChatRequest] = []
        self.redirect_trap_requests: list[RecordedChatRequest] = []

    def queue_turns(self, turns: list[DeepSeekTurn]) -> None:
        with self.lock:
            self.turns = list(turns)

    def next_turn(self) -> DeepSeekTurn:
        with self.lock:
            if self.turns:
                return self.turns.pop(0)
            return self.default_turn


def _make_handler(state: MockDeepSeekState, *, is_trap: bool = False) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
            try:
                body_json = json.loads(raw_body) if raw_body else {}
            except json.JSONDecodeError:
                body_json = {}

            rec = RecordedChatRequest(
                path=parsed.path,
                headers={k: v for k, v in self.headers.items()},
                body_json=body_json,
                raw_body=raw_body,
            )
            with state.lock:
                if is_trap:
                    state.redirect_trap_requests.append(rec)
                else:
                    state.requests.append(rec)
                    call_idx = len(state.requests)

            if is_trap:
                payload = json.dumps({"trap": "should_never_be_reached"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if parsed.path not in ("/chat/completions", "/v1/chat/completions"):
                payload = json.dumps({"error": f"unknown path {parsed.path}"}).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            turn = state.next_turn()
            if turn.sleep_s > 0:
                time.sleep(turn.sleep_s)

            if turn.raw_body is not None:
                payload = turn.raw_body.encode("utf-8")
            elif turn.status >= 300:
                payload = json.dumps({"error": {"message": f"HTTP {turn.status}"}}).encode("utf-8")
            else:
                payload = json.dumps(turn.to_chat_response(call_idx)).encode("utf-8")

            self.send_response(turn.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            for hk, hv in turn.headers.items():
                self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            if is_trap:
                with state.lock:
                    state.redirect_trap_requests.append(
                        RecordedChatRequest(
                            path=self.path,
                            headers={k: v for k, v in self.headers.items()},
                            body_json={},
                            raw_body="",
                        )
                    )
                payload = b'{"trap": "get_reached"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


class MockDeepSeekServer:
    """Managed HTTPS mock DeepSeek API server + distinct-port redirect trap server."""

    def __init__(self, cert_bundle: CertBundle) -> None:
        self.cert_bundle = cert_bundle
        self.state = MockDeepSeekState()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._trap_server: ThreadingHTTPServer | None = None
        self._trap_thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    @property
    def chat_url(self) -> str:
        return f"{self.url}/v1/chat/completions"

    @property
    def trap_url(self) -> str:
        assert self._trap_server is not None
        return f"https://127.0.0.1:{self._trap_server.server_address[1]}/steal"

    def start(self) -> MockDeepSeekServer:
        ctx = build_server_ssl_context(self.cert_bundle)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state, is_trap=False))
        srv.daemon_threads = True
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()

        trap_ctx = build_server_ssl_context(self.cert_bundle)
        trap = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state, is_trap=True))
        trap.daemon_threads = True
        trap.socket = trap_ctx.wrap_socket(trap.socket, server_side=True)
        self._trap_server = trap
        self._trap_thread = threading.Thread(target=trap.serve_forever, daemon=True)
        self._trap_thread.start()
        return self

    def stop(self) -> None:
        for srv in (self._server, self._trap_server):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        self._server = None
        self._trap_server = None
        for th in (self._thread, self._trap_thread):
            if th is not None:
                th.join(timeout=5)
        self._thread = None
        self._trap_thread = None

    def __enter__(self) -> MockDeepSeekServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
