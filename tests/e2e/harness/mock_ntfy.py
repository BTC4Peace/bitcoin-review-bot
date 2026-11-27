"""HTTPS Mock ntfy server supporting SSE streaming and POST wake-ups."""

from __future__ import annotations

import json
import queue
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .certs import CertBundle, build_server_ssl_context


@dataclass
class RecordedNtfyRequest:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: str
    status: int = 200


@dataclass
class SseScriptStep:
    """One scripted frame or action during an SSE connection."""

    raw_bytes: bytes | None = None
    delay_s: float = 0.0
    drop_connection: bool = False


class MockNtfyState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.expected_bearer_token: str | None = None
        self.get_faults: list[int | tuple[int, dict[str, str]]] = []
        self.post_faults: list[int] = []
        self.sse_scripts: list[list[SseScriptStep]] = []
        self.requests: list[RecordedNtfyRequest] = []
        self.post_events: list[RecordedNtfyRequest] = []
        self.sse_connect_count: int = 0
        self.sse_connect_timestamps: list[float] = []
        self._live_queues: list[queue.Queue[SseScriptStep | None]] = []
        self.first_sse_connected = threading.Event()

    def register_live_queue(self) -> queue.Queue[SseScriptStep | None]:
        q: queue.Queue[SseScriptStep | None] = queue.Queue()
        with self.lock:
            self._live_queues.append(q)
        return q

    def unregister_live_queue(self, q: queue.Queue[SseScriptStep | None]) -> None:
        with self.lock:
            if q in self._live_queues:
                self._live_queues.remove(q)

    def push_sse_raw(self, raw_text: str) -> None:
        step = SseScriptStep(raw_bytes=raw_text.encode("utf-8"))
        with self.lock:
            for q in self._live_queues:
                q.put(step)

    def push_sse_message(
        self,
        topic: str,
        *,
        message: str = "",
        event_name: str = "message",
        extra_fields: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "id": "msg1",
            "time": 1700000000,
            "event": event_name,
            "topic": topic,
            "message": message,
        }
        if extra_fields:
            payload.update(extra_fields)
        frame = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
        self.push_sse_raw(frame)

    def drop_active_streams(self) -> None:
        with self.lock:
            for q in self._live_queues:
                q.put(SseScriptStep(drop_connection=True))

    def queue_sse_script(self, steps: list[SseScriptStep]) -> None:
        with self.lock:
            self.sse_scripts.append(list(steps))

    def pop_sse_script(self) -> list[SseScriptStep] | None:
        with self.lock:
            if self.sse_scripts:
                return self.sse_scripts.pop(0)
            return None


def _make_handler(state: MockNtfyState) -> type[BaseHTTPRequestHandler]:
    import time

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_auth(self) -> bool:
            if state.expected_bearer_token is None:
                return True
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.expected_bearer_token}":
                body = b'{"error":"unauthorized"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            rec = RecordedNtfyRequest(
                method="GET",
                path=parsed.path,
                query=parsed.query,
                headers={k: v for k, v in self.headers.items()},
                body="",
            )
            with state.lock:
                state.requests.append(rec)

            if not self._check_auth():
                rec.status = 401
                return

            with state.lock:
                fault_headers: dict[str, str] = {}
                if state.get_faults:
                    fault_item = state.get_faults.pop(0)
                    if isinstance(fault_item, tuple):
                        code, fault_headers = int(fault_item[0]), dict(fault_item[1])
                    else:
                        code = int(fault_item)
                else:
                    code = 0
                if code:
                    rec.status = code
                state.sse_connect_count += 1
                state.sse_connect_timestamps.append(time.monotonic())

            if code:
                body = json.dumps({"error": f"injected {code}"}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in fault_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(body)
                return

            live_q = state.register_live_queue()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.flush()
                state.first_sse_connected.set()

                script = state.pop_sse_script()
                if script is not None:
                    for step in script:
                        if state.stop_event.is_set():
                            return
                        if step.delay_s > 0:
                            if state.stop_event.wait(step.delay_s):
                                return
                        if step.raw_bytes:
                            self.wfile.write(step.raw_bytes)
                            self.wfile.flush()
                        if step.drop_connection:
                            return
                else:
                    # Default: emit open event and hold stream until live pushes or stop
                    self.wfile.write(b'event: open\ndata: {"event":"open"}\n\n')
                    self.wfile.flush()

                while not state.stop_event.is_set():
                    try:
                        step = live_q.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if step is None:
                        return
                    if step.delay_s > 0:
                        if state.stop_event.wait(step.delay_s):
                            return
                    if step.raw_bytes:
                        self.wfile.write(step.raw_bytes)
                        self.wfile.flush()
                    if step.drop_connection:
                        return
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            finally:
                state.unregister_live_queue(live_q)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
            rec = RecordedNtfyRequest(
                method="POST",
                path=parsed.path,
                query=parsed.query,
                headers={k: v for k, v in self.headers.items()},
                body=body,
            )
            with state.lock:
                state.requests.append(rec)

            if not self._check_auth():
                rec.status = 401
                return

            with state.lock:
                fault = state.post_faults.pop(0) if state.post_faults else 0
                rec.status = fault if fault else 200
                state.post_events.append(rec)

            if fault:
                resp = json.dumps({"error": f"injected {fault}"}).encode("utf-8")
                self.send_response(fault)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            resp = json.dumps({"id": "wake1", "event": "message"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    return Handler


class MockNtfyServer:
    """Managed HTTPS mock ntfy server."""

    def __init__(self, cert_bundle: CertBundle) -> None:
        self.cert_bundle = cert_bundle
        self.state = MockNtfyState()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def start(self) -> MockNtfyServer:
        self.state.stop_event.clear()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        srv.daemon_threads = True
        srv.socket = build_server_ssl_context(self.cert_bundle).wrap_socket(srv.socket, server_side=True)
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.state.stop_event.set()
        self.state.drop_active_streams()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> MockNtfyServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
