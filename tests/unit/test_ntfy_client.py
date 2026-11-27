"""Unit tests for bitcoin_review_bot.ntfy_client."""

from __future__ import annotations

import http.client
import http.server
import io
import os
import random
import socketserver
import threading
import time
import unittest
import urllib.error
from email.message import Message
from unittest import mock

from bitcoin_review_bot.config import NtfyConfig
from bitcoin_review_bot.ntfy_client import (
    NtfyConfigError,
    NtfySubscriber,
    SseEvent,
    SseParser,
    build_sse_url,
    subscribe_sse,
    validate_ntfy_topic,
    validate_ntfy_url,
)


class _FakeSseResponse:
    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)
        self.closed = False

    def read1(self, _limit: int = -1) -> bytes:
        if self.closed or not self._lines:
            return b""
        return self._lines.pop(0)

    def readline(self, _limit: int = -1) -> bytes:
        return self.read1(_limit)

    def close(self) -> None:
        self.closed = True


class NtfyClientTests(unittest.TestCase):
    def test_validate_ntfy_url_and_build_sse_url(self) -> None:
        self.assertEqual(validate_ntfy_url("https://ntfy.sh/"), "https://ntfy.sh")
        self.assertEqual(validate_ntfy_url("http://127.0.0.1:8080/prefix/"), "http://127.0.0.1:8080/prefix")
        self.assertEqual(
            build_sse_url("https://ntfy.sh/", "btc-wake"),
            "https://ntfy.sh/btc-wake/sse?since=none",
        )
        self.assertEqual(
            build_sse_url("https://ntfy.sh", "topic%1"),
            "https://ntfy.sh/topic%251/sse?since=none",
        )

        for bad_url in (
            "",
            "   ",
            "ftp://ntfy.sh",
            "https://",
            "https://ntfy.sh:99999",
            "https://ntfy.sh:abc",
            "https://ntfy.sh?",
            "https://ntfy.sh#",
            "https://ntfy.sh?foo=bar",
            "https://ntfy.sh#frag",
            "https://user:pass@ntfy.sh",
            "https://ntfy.sh/\n",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(NtfyConfigError):
                    validate_ntfy_url(bad_url)

        with self.assertRaises(NtfyConfigError):
            validate_ntfy_url("http://127.0.0.1:8080", require_https=True)

        for bad_topic in ("", "   ", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a b", "bad\ntopic"):
            with self.subTest(bad_topic=bad_topic):
                with self.assertRaises(NtfyConfigError):
                    validate_ntfy_topic(bad_topic)

    def test_sse_parser_events_multiline_comments_bom_and_caps(self) -> None:
        parser = SseParser(max_event_bytes=64)
        stream = (
            "\ufeff: initial comment\r\n"
            "\r\n"
            "event: open\r\n"
            'data: {"event":"open"}\r\n'
            "\r\n"
            "event: keepalive\n"
            'data: {"event":"keepalive"}\n'
            "\n"
            "id: ev-42\n"
            "data: line1\n"
            "data: line2\r"
            "\r"
            ": trailing comment\n"
            "\n"
        )
        events: list[SseEvent] = []
        for idx in range(0, len(stream), 7):
            events.extend(parser.feed_chunk(stream[idx : idx + 7]))

        self.assertEqual(len(events), 3)
        self.assertEqual(events[0], SseEvent(event="open", data='{"event":"open"}', event_id=""))
        self.assertEqual(events[1], SseEvent(event="keepalive", data='{"event":"keepalive"}', event_id=""))
        self.assertEqual(events[2], SseEvent(event="message", data="line1\nline2", event_id="ev-42"))

        # Event byte cap enforcement
        with self.assertRaises(RuntimeError):
            parser.feed_line("data: " + ("x" * 70) + "\n")

    def test_subscriber_auth_and_zero_payload_trust(self) -> None:
        cfg = NtfyConfig(url="https://ntfy.example.com", topic="my-topic", token_env="NTFY_TEST_TOK")
        wakeups: list[str] = []
        stop_event = threading.Event()
        sub = NtfySubscriber(
            cfg,
            on_wakeup=lambda: wakeups.append("woke"),
            stop_event=stop_event,
        )

        captured_reqs: list[object] = []
        fake_resp = _FakeSseResponse(
            [
                b"event: open\n",
                b'data: {"event":"open"}\n',
                b"\n",
                b": heartbeat\n",
                b"\n",
                b"event: keepalive\n",
                b'data: {"event":"keepalive"}\n',
                b"\n",
                b"event: message\n",
                b'data: {"pr_number": 999, "cmd": "rm -rf /", "click": "https://evil.invalid"}\n',
                b"\n",
            ]
        )

        class _FakeOpener:
            def open(self, req, timeout=None):  # noqa: ANN001
                captured_reqs.append(req)
                return fake_resp

        with (
            mock.patch.dict(os.environ, {"NTFY_TEST_TOK": "ntfy_secret_token_999"}, clear=False),
            mock.patch.object(sub, "_build_opener", return_value=_FakeOpener()),
        ):
            connected = sub.listen_once()

        self.assertTrue(connected)
        self.assertEqual(len(captured_reqs), 1)
        req = captured_reqs[0]
        self.assertEqual(req.full_url, "https://ntfy.example.com/my-topic/sse?since=none")  # type: ignore[attr-defined]
        self.assertEqual(req.get_header("Authorization"), "Bearer ntfy_secret_token_999")  # type: ignore[attr-defined]
        # Only the `message` event triggers wakeup; open/keepalive/comments do not.
        self.assertEqual(wakeups, ["woke"])

        # Empty token omits Authorization header
        captured_reqs.clear()
        fake_resp2 = _FakeSseResponse([b"event: open\ndata: ok\n\n"])
        with (
            mock.patch.dict(os.environ, {"NTFY_TEST_TOK": ""}, clear=False),
            mock.patch.object(sub, "_build_opener", return_value=_FakeOpener()),
        ):
            fake_resp = fake_resp2
            sub.listen_once()
        self.assertIsNone(captured_reqs[0].get_header("Authorization"))  # type: ignore[attr-defined]

    def test_subscriber_honors_ssl_cert_file_and_backoff_redacts_token(self) -> None:
        cfg = NtfyConfig(
            url="https://ntfy.example.com",
            topic="t1",
            token_env="NTFY_TEST_TOK",
            reconnect_initial_s=0.25,
            reconnect_max_s=2.0,
        )
        stop_event = threading.Event()
        sub = NtfySubscriber(cfg, stop_event=stop_event, rng=random.Random(0))

        with (
            mock.patch.dict(
                os.environ,
                {"SSL_CERT_FILE": "/tmp/custom-ca.pem", "SSL_CERT_DIR": "/tmp/certs"},
                clear=False,
            ),
            mock.patch("bitcoin_review_bot.ntfy_client.ssl.create_default_context") as mock_ctx,
        ):
            sub._build_opener()
        mock_ctx.assert_called_once_with(cafile="/tmp/custom-ca.pem", capath="/tmp/certs")

        # Verify bounded exponential backoff + equal jitter
        for attempt, low, high in ((0, 0.125, 0.25), (1, 0.25, 0.5), (2, 0.5, 1.0), (10, 1.0, 2.0)):
            val = sub._compute_backoff(attempt)
            self.assertGreaterEqual(val, low)
            self.assertLessEqual(val, high)

        # Verify HTTPError redacts token and invokes wait/stop cleanly
        err_stream = io.BytesIO(b"")
        http_err = urllib.error.HTTPError(
            "https://ntfy.example.com/t1/sse",
            502,
            "Bad Gateway token=ntfy_secret_token_999",
            Message(),
            err_stream,
        )
        call_count = 0

        def _fake_listen() -> bool:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise http_err
            if call_count == 2:
                raise http.client.RemoteDisconnected("drop")
            stop_event.set()
            return True

        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"NTFY_TEST_TOK": "ntfy_secret_token_999"}, clear=False),
            mock.patch.object(sub, "listen_once", side_effect=_fake_listen),
            mock.patch.object(stop_event, "wait", return_value=False) as mock_wait,
            mock.patch("sys.stderr", stderr_buf),
        ):
            sub.run_forever()

        self.assertGreaterEqual(mock_wait.call_count, 2)
        self.assertNotIn("ntfy_secret_token_999", stderr_buf.getvalue())
        self.assertIn("[REDACTED]", stderr_buf.getvalue())

    def test_subscribe_sse_convenience_and_oversized_line_rejected(self) -> None:
        cfg = NtfyConfig(url="https://ntfy.example.com", topic="t2", token_env="")
        stop_event = threading.Event()
        sub = NtfySubscriber(cfg, stop_event=stop_event, max_line_bytes=16)

        oversized_resp = _FakeSseResponse([b"data: " + (b"A" * 30)])

        class _Opener:
            def open(self, req, timeout=None):  # noqa: ANN001
                return oversized_resp

        with mock.patch.object(sub, "_build_opener", return_value=_Opener()):
            with self.assertRaises(RuntimeError):
                sub.listen_once()

        # subscribe_sse delegates cleanly and exits when stop_event is already set
        stop_event.set()
        subscribe_sse(cfg, lambda: None, stop_event=stop_event)

    def test_sse_parser_strict_max_line_bytes_and_post_error_reset(self) -> None:
        parser = SseParser(max_line_bytes=16, max_event_bytes=64)

        # Exact 16-byte line ending in \n succeeds
        self.assertIsNone(parser.feed_line("data: " + ("x" * 9) + "\n"))
        ev = parser.feed_line("\n")
        self.assertEqual(ev, SseEvent(event="message", data="x" * 9))

        # 17-byte line ending in \n must raise RuntimeError and reset state
        self.assertIsNone(parser.feed_line("event: custom\n"))
        with self.assertRaises(RuntimeError):
            parser.feed_line("data: " + ("x" * 10) + "\n")
        # Subsequent valid frame should not retain stale "event: custom"
        self.assertEqual(
            parser.feed_chunk("data: ok\n\n"),
            [SseEvent(event="message", data="ok")],
        )

        # feed_chunk enforces max_line_bytes on incomplete buffered lines and terminated lines
        with self.assertRaises(RuntimeError):
            parser.feed_chunk("data: " + ("y" * 20))
        with self.assertRaises(RuntimeError):
            parser.feed_chunk("data: " + ("z" * 10) + "\n")
        # Split \r + \n crossing 16 -> 17 bytes must also raise
        self.assertEqual(parser.feed_chunk("data: " + ("a" * 9) + "\r"), [])
        with self.assertRaises(RuntimeError):
            parser.feed_chunk("\ndata: b\n\n")
        # Clean recovery after error
        self.assertEqual(
            parser.feed_chunk("data: recovered\r\r"),
            [SseEvent(event="message", data="recovered")],
        )

    def test_live_http_stop_unblocks_fast_without_attribute_error(self) -> None:
        hold = threading.Event()
        conn = threading.Event()

        class _IdleHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"event: open\ndata: {}\n\n")
                self.wfile.flush()
                conn.set()
                hold.wait(timeout=5.0)

            def log_message(self, *args: object) -> None:
                return None

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _IdleHandler)
        srv.daemon_threads = True
        srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
        srv_thread.start()
        try:
            cfg = NtfyConfig(
                url=f"http://127.0.0.1:{srv.server_address[1]}",
                topic="t",
                token_env="",
                socket_timeout_s=10.0,
            )
            sub = NtfySubscriber(cfg)
            errors: list[BaseException] = []

            def _runner() -> None:
                try:
                    sub.run_forever()
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            t = threading.Thread(target=_runner, daemon=True)
            t.start()
            self.assertTrue(conn.wait(3.0))
            time.sleep(0.05)
            t0 = time.monotonic()
            sub.stop()
            t.join(2.0)
            elapsed = time.monotonic() - t0
            self.assertFalse(t.is_alive())
            self.assertLess(elapsed, 1.0)
            self.assertEqual(errors, [])
        finally:
            hold.set()
            srv.shutdown()
            srv.server_close()

    def test_live_http_bare_cr_wakeup_and_strict_max_line_bytes_and_idle_timeout(self) -> None:
        class _StreamHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path.startswith("/cr/"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b"event: message\rdata: wake\r\r")
                    self.wfile.flush()
                elif self.path.startswith("/long/"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b"data: " + (b"A" * 10) + b"\n")
                    self.wfile.flush()
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    self.wfile.write(b"event: open\ndata: {}\n\n")
                    self.wfile.flush()
                    time.sleep(1.0)

            def log_message(self, *args: object) -> None:
                return None

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _StreamHandler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"

            # Bare \r live SSE stream wakes subscriber
            wakeups: list[str] = []
            sub_cr = NtfySubscriber(
                NtfyConfig(url=base, topic="cr", token_env="", socket_timeout_s=5.0),
                on_wakeup=lambda: wakeups.append("woke"),
            )
            self.assertTrue(sub_cr.listen_once())
            self.assertEqual(wakeups, ["woke"])

            # 17-byte line ending in \n raises RuntimeError when max_line_bytes=16
            sub_long = NtfySubscriber(
                NtfyConfig(url=base, topic="long", token_env="", socket_timeout_s=5.0),
                max_line_bytes=16,
            )
            with self.assertRaises(RuntimeError):
                sub_long.listen_once()

            # Idle socket exceeding socket_timeout_s raises TimeoutError
            sub_idle = NtfySubscriber(
                NtfyConfig(url=base, topic="idle", token_env="", socket_timeout_s=0.35),
            )
            with self.assertRaises(TimeoutError):
                sub_idle.listen_once()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_subscriber_resolves_topic_from_env_or_credential_manager_and_redacts_topic(self) -> None:
        cfg = NtfyConfig(url="https://ntfy.example.com", topic="", topic_env="NTFY_SECRET_TOPIC", token_env="")

        # Missing from both env and Credential Manager raises NtfyConfigError
        with (
            mock.patch.dict(os.environ, {"BITCOIN_REVIEW_BOT_DISABLE_CREDENTIAL_MANAGER": "1"}, clear=False),
            self.assertRaises(NtfyConfigError),
        ):
            os.environ.pop("NTFY_SECRET_TOPIC", None)
            NtfySubscriber(cfg)

        # Resolves from Credential Manager fallback when env var is unset
        with (
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch("bitcoin_review_bot.config.credential_manager_enabled", return_value=True),
            mock.patch("bitcoin_review_bot.config.lookup_credential_manager", return_value="cred-mgr-secret-topic-99") as mock_lookup,
        ):
            os.environ.pop("NTFY_SECRET_TOPIC", None)
            sub = NtfySubscriber(cfg)
        mock_lookup.assert_called_once_with("NTFY_SECRET_TOPIC")
        self.assertEqual(sub.sse_url, "https://ntfy.example.com/cred-mgr-secret-topic-99/sse?since=none")

        # Connection errors containing the secret topic name must redact it from stderr
        stop_event = threading.Event()
        sub.stop_event = stop_event
        stderr_buf = io.StringIO()

        with (
            mock.patch.object(sub, "listen_once", side_effect=RuntimeError("failed https://ntfy.example.com/cred-mgr-secret-topic-99/sse")),
            mock.patch.object(stop_event, "wait", side_effect=lambda _d: stop_event.set() or True),
            mock.patch("sys.stderr", stderr_buf),
        ):
            sub.run_forever()

        self.assertNotIn("cred-mgr-secret-topic-99", stderr_buf.getvalue())
        self.assertIn("[REDACTED]", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
