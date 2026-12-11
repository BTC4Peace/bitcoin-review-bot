"""Unit tests for bitcoin_review_bot.http_client."""

from __future__ import annotations

import io
import json
import ssl
import urllib.error
import urllib.request
from email.message import Message
from unittest import TestCase, mock

from bitcoin_review_bot.http_client import (
    MAX_RETRY_AFTER_SECONDS,
    MIN_RETRY_AFTER_SECONDS,
    _NoRedirectHandler,
    _retry_delay,
    get_json,
    is_allowed_local_http_host,
    post_json,
)


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._body
        return self._body[:n]

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.closed = True


class _TrackableStream(io.BytesIO):
    def __init__(self, initial: bytes = b"") -> None:
        super().__init__(initial)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


def _make_http_error(code: int, body: bytes = b"err", headers: dict[str, str] | None = None) -> tuple[urllib.error.HTTPError, _TrackableStream]:
    hdrs = Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    stream = _TrackableStream(body)
    err = urllib.error.HTTPError("https://api.example.com/v1", code, f"HTTP {code}", hdrs, stream)
    return err, stream


class HttpClientTests(TestCase):
    def test_rejects_non_https_and_invalid_inputs_before_network(self) -> None:
        for bad_url in (
            "",
            "   ",
            "http://api.example.com/v1",
            "file:///etc/passwd",
            "https://",
            "https://@/",
            "https://[invalid",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    post_json(bad_url, {}, {})

        with self.assertRaises(ValueError):
            post_json("https://api.example.com/v1", {}, {}, timeout=0)
        with self.assertRaises(ValueError):
            post_json("https://api.example.com/v1", {}, {}, timeout=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            post_json("https://api.example.com/v1", {}, {}, max_response_bytes=0)
        with self.assertRaises(ValueError):
            post_json("https://api.example.com/v1", {}, {}, max_attempts=0)

    def test_no_redirect_handler_refuses_redirect_and_closes_fp(self) -> None:
        handler = _NoRedirectHandler()
        req = urllib.request.Request("https://api.example.com/v1", method="POST")
        fp = _TrackableStream(b"redirect")
        hdrs = Message()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, fp, 302, "Found", hdrs, "https://evil.example.com/steal")
        self.assertEqual(ctx.exception.code, 302)
        self.assertIn("Redirect refused", str(ctx.exception.reason))
        ctx.exception.close()

    def test_retry_delay_parses_integer_and_fractional_and_clamps(self) -> None:
        err_int, _ = _make_http_error(429, headers={"Retry-After": "12"})
        self.assertEqual(_retry_delay(err_int, 1), 12.0)
        err_int.close()

        err_frac, _ = _make_http_error(429, headers={"Retry-After": "0.1"})
        self.assertEqual(_retry_delay(err_frac, 1), 0.1)
        err_frac.close()

        err_low, _ = _make_http_error(429, headers={"Retry-After": "0"})
        self.assertEqual(_retry_delay(err_low, 1), MIN_RETRY_AFTER_SECONDS)
        err_low.close()

        err_high, _ = _make_http_error(429, headers={"Retry-After": "999"})
        self.assertEqual(_retry_delay(err_high, 1), MAX_RETRY_AFTER_SECONDS)
        err_high.close()

        err_bad, _ = _make_http_error(429, headers={"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"})
        self.assertEqual(_retry_delay(err_bad, 2), 10.0)
        err_bad.close()

        err_503, _ = _make_http_error(503)
        self.assertEqual(_retry_delay(err_503, 1), 5.0)
        err_503.close()

    def test_retries_on_429_and_503_and_closes_http_error_streams(self) -> None:
        err1, s1 = _make_http_error(429, b"rate limit", {"Retry-After": "0.05"})
        err2, s2 = _make_http_error(503, b"unavailable")
        ok_resp = _FakeResponse(json.dumps({"ok": True}).encode("utf-8"))

        fake_opener = mock.MagicMock()
        fake_opener.open.side_effect = [err1, err2, ok_resp]

        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
            mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock,
        ):
            res = post_json("https://api.example.com/v1", {"Authorization": "Bearer x"}, {"a": 1})

        self.assertEqual(res, {"ok": True})
        self.assertTrue(s1.was_closed)
        self.assertTrue(s2.was_closed)
        self.assertTrue(ok_resp.closed)
        self.assertEqual(sleep_mock.call_args_list, [mock.call(0.05), mock.call(10.0)])

    def test_does_not_retry_on_401_or_302_and_closes_stream(self) -> None:
        for code in (302, 400, 401, 403, 404):
            with self.subTest(code=code):
                err, stream = _make_http_error(code, b"denied")
                fake_opener = mock.MagicMock()
                fake_opener.open.side_effect = [err]
                with (
                    mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
                    mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock,
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        post_json("https://api.example.com/v1", {}, {})
                self.assertIn(f"HTTP {code}", str(ctx.exception))
                self.assertTrue(stream.was_closed)
                sleep_mock.assert_not_called()

    def test_retries_on_network_and_json_errors(self) -> None:
        ok_resp = _FakeResponse(b'{"recovered": 1}')
        fake_opener = mock.MagicMock()
        fake_opener.open.side_effect = [
            urllib.error.URLError("reset"),
            _FakeResponse(b"{bad json"),
            ok_resp,
        ]
        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
            mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock,
        ):
            res = post_json("https://api.example.com/v1", {}, {})
        self.assertEqual(res, {"recovered": 1})
        self.assertEqual(sleep_mock.call_args_list, [mock.call(5.0), mock.call(10.0)])

    def test_enforces_response_size_cap_and_dict_json(self) -> None:
        big_resp = _FakeResponse(b"x" * 200)
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = big_resp
        with mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener):
            with self.assertRaises(RuntimeError) as ctx:
                post_json("https://api.example.com/v1", {}, {}, max_response_bytes=100)
        self.assertIn("size limit", str(ctx.exception))

        list_resp = _FakeResponse(b"[1, 2, 3]")
        fake_opener.open.return_value = list_resp
        with mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener):
            with self.assertRaises(RuntimeError) as ctx2:
                post_json("https://api.example.com/v1", {}, {})
        self.assertIn("non-object JSON", str(ctx2.exception))

    def test_deadline_and_ssl_context_propagation(self) -> None:
        custom_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        fake_opener = mock.MagicMock()
        fake_opener.open.return_value = _FakeResponse(b'{"ok": true}')

        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.HTTPSHandler") as https_handler_cls,
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
        ):
            post_json("https://api.example.com/v1", {}, {}, ssl_context=custom_ctx)
        https_handler_cls.assert_called_once_with(context=custom_ctx)

        with self.assertRaises(TimeoutError):
            post_json("https://api.example.com/v1", {}, {}, deadline_monotonic=0.0)

    def test_retries_on_500_502_504_and_closes_streams(self) -> None:
        for code in (500, 502, 504):
            with self.subTest(code=code):
                err, stream = _make_http_error(code, b"server error")
                ok_resp = _FakeResponse(b'{"ok": true}')
                fake_opener = mock.MagicMock()
                fake_opener.open.side_effect = [err, ok_resp]
                with (
                    mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
                    mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock,
                ):
                    res = post_json("https://api.example.com/v1", {}, {})
                self.assertEqual(res, {"ok": True})
                self.assertTrue(stream.was_closed)
                self.assertTrue(ok_resp.closed)
                sleep_mock.assert_called_once_with(5.0)

    def test_deadline_expiration_mid_request_and_during_retry_sleep(self) -> None:
        # 1. Deadline expires mid-request (max_attempts=1): must raise TimeoutError, not RuntimeError
        fake_opener = mock.MagicMock()
        fake_opener.open.side_effect = TimeoutError("The read operation timed out")
        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener),
            mock.patch("bitcoin_review_bot.http_client.time.monotonic", side_effect=[100.0, 101.0]),
        ):
            with self.assertRaises(TimeoutError):
                post_json(
                    "https://api.example.com/v1",
                    {},
                    {},
                    max_attempts=1,
                    deadline_monotonic=100.5,
                )

        # 2. Deadline expires during retry sleep after 429 / URLError
        err_429, s_429 = _make_http_error(429, b"slow down", {"Retry-After": "10"})
        fake_opener2 = mock.MagicMock()
        fake_opener2.open.side_effect = [err_429]
        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener2),
            mock.patch("bitcoin_review_bot.http_client.time.monotonic", side_effect=[100.0, 100.1]),
            mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock,
        ):
            with self.assertRaises(TimeoutError):
                post_json(
                    "https://api.example.com/v1",
                    {},
                    {},
                    max_attempts=3,
                    deadline_monotonic=105.0,
                )
        self.assertTrue(s_429.was_closed)
        sleep_mock.assert_not_called()

        fake_opener3 = mock.MagicMock()
        fake_opener3.open.side_effect = [urllib.error.URLError("transient")]
        with (
            mock.patch("bitcoin_review_bot.http_client.urllib.request.build_opener", return_value=fake_opener3),
            mock.patch("bitcoin_review_bot.http_client.time.monotonic", side_effect=[100.0, 100.1, 100.1]),
            mock.patch("bitcoin_review_bot.http_client.time.sleep") as sleep_mock2,
        ):
            with self.assertRaises(TimeoutError):
                post_json(
                    "https://api.example.com/v1",
                    {},
                    {},
                    max_attempts=3,
                    deadline_monotonic=102.0,
                )
        sleep_mock2.assert_not_called()

    def test_is_allowed_local_http_host_and_allow_local_http(self) -> None:
        for allowed in (
            "127.0.0.1",
            "localhost",
            "LOCALHOST",
            "::1",
            "startos.internal",
            "StartOS.Internal",
            "bitcoin-audit-worker",
            "BITCOIN-AUDIT-WORKER",
            "10.0.3.1",
            "10.0.3.42",
            "10.0.3.254",
        ):
            with self.subTest(allowed=allowed):
                self.assertTrue(is_allowed_local_http_host(allowed))

        for disallowed in (
            "",
            None,
            "api.example.com",
            "10.0.4.1",
            "10.0.2.1",
            "192.168.1.10",
            "127.0.0.2",
            "not-a-host",
            "::ffff:10.0.3.1",
        ):
            with self.subTest(disallowed=disallowed):
                self.assertFalse(is_allowed_local_http_host(disallowed))

        # Default allow_local_http=False refuses even localhost / bridge HTTP
        for local_url in (
            "http://127.0.0.1:8787/v1/health",
            "http://localhost:8787/v1/health",
            "http://[::1]:8787/v1/health",
            "http://startos.internal:8787/v1/health",
            "http://10.0.3.1:8787/v1/health",
        ):
            with self.subTest(local_url=local_url):
                with self.assertRaises(ValueError):
                    get_json(local_url, {})
                with self.assertRaises(ValueError):
                    post_json(local_url, {}, {})

        # With allow_local_http=True, non-allowlisted HTTP hosts are still refused
        for bad_http_url in (
            "http://api.example.com/v1/health",
            "http://10.0.4.1:8787/v1/health",
            "http://169.254.169.254/latest/meta-data",
            "file:///etc/passwd",
        ):
            with self.subTest(bad_http_url=bad_http_url):
                with self.assertRaises(ValueError):
                    get_json(bad_http_url, {}, allow_local_http=True)

        # With allow_local_http=True, allowlisted local/bridge HTTP succeeds and preserves _NoRedirectHandler
        for ok_url in (
            "http://127.0.0.1:8787/v1/health",
            "http://localhost:8787/v1/health",
            "http://[::1]:8787/v1/health",
            "http://startos.internal:8787/v1/health",
            "http://10.0.3.5:8787/v1/health",
        ):
            fake_opener = mock.MagicMock()
            fake_opener.open.return_value = _FakeResponse(b'{"status": "ok"}')
            with (
                self.subTest(ok_url=ok_url),
                mock.patch(
                    "bitcoin_review_bot.http_client.urllib.request.build_opener",
                    return_value=fake_opener,
                ) as build_mock,
            ):
                res = get_json(ok_url, {}, allow_local_http=True)
            self.assertEqual(res, {"status": "ok"})
            handlers = build_mock.call_args.args
            self.assertTrue(any(isinstance(h, _NoRedirectHandler) for h in handlers))
