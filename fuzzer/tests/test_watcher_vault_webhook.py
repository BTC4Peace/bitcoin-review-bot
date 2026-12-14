"""Tests for AuditWorkerWatcher, CrashVault, and DiscordWebhookNotifier."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from bitcoin_fuzz_lab.audit_worker_watcher import AuditWorkerWatcher, is_worker_busy
from bitcoin_fuzz_lab.config import FuzzerConfig
from bitcoin_fuzz_lab.crash_vault import (
    MAX_BASE64_REPRO_BYTES,
    CrashVault,
    normalize_crash_signature,
)
from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier


class AuditWorkerWatcherTests(unittest.TestCase):
    def test_is_worker_busy_conditions(self) -> None:
        self.assertEqual(is_worker_busy({}), (False, ""))
        self.assertEqual(is_worker_busy({"dynamic": "invalid"}), (False, ""))
        self.assertEqual(
            is_worker_busy({"dynamic": {"active_job_id": "", "queued_jobs": 0, "state": "idle"}}),
            (False, ""),
        )

        busy_job, reason_job = is_worker_busy(
            {"dynamic": {"active_job_id": "pr-42-abc", "queued_jobs": 0, "state": "running"}}
        )
        self.assertTrue(busy_job)
        self.assertIn("active_job:pr-42-abc", reason_job)

        busy_q, reason_q = is_worker_busy(
            {"dynamic": {"active_job_id": "", "queued_jobs": 2, "state": "idle"}}
        )
        self.assertTrue(busy_q)
        self.assertIn("queued_jobs:2", reason_q)

        busy_w, reason_w = is_worker_busy(
            {"dynamic": {"active_job_id": "", "queued_jobs": 0, "state": "warming"}}
        )
        self.assertTrue(busy_w)
        self.assertIn("state:warming", reason_w)

    def test_watcher_pauses_resumes_fails_open_and_sends_bearer_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            token_file = Path(tmp) / "creds.json"
            token_file.write_text(json.dumps({"apiKey": "worker-secret-token-123"}), encoding="utf-8")

            captured_headers: list[dict[str, str]] = []
            mode = {"state": "busy"}

            def fake_get(url: str, headers: dict[str, str], timeout: float):
                self.assertEqual(url, "http://127.0.0.1:8787/v1/health")
                self.assertGreaterEqual(timeout, 1.0)
                captured_headers.append(dict(headers))
                if mode["state"] == "busy":
                    return 200, json.dumps(
                        {"dynamic": {"active_job_id": "job-9", "queued_jobs": 1, "state": "running"}}
                    )
                if mode["state"] == "warming":
                    return 200, json.dumps(
                        {"dynamic": {"active_job_id": "", "queued_jobs": 0, "state": "warming"}}
                    )
                if mode["state"] == "idle":
                    return 200, json.dumps(
                        {"dynamic": {"active_job_id": "", "queued_jobs": 0, "state": "idle"}}
                    )
                if mode["state"] == "503":
                    return 503, "Service Unavailable"
                if mode["state"] == "timeout":
                    raise TimeoutError("timed out")
                raise urllib.error.URLError("connection refused")

            cfg = FuzzerConfig(
                data_dir=Path(tmp),
                audit_worker_url="http://127.0.0.1:8787",
                audit_worker_token_file=token_file,
                audit_worker_poll_s=2.0,
            )
            pause_ev = threading.Event()
            watcher = AuditWorkerWatcher(cfg, pause_event=pause_ev, http_get_fn=fake_get)

            st_busy = watcher.poll_once()
            self.assertTrue(st_busy.configured)
            self.assertTrue(st_busy.reachable)
            self.assertTrue(st_busy.busy)
            self.assertTrue(pause_ev.is_set())
            self.assertEqual(captured_headers[-1]["Authorization"], "Bearer worker-secret-token-123")

            mode["state"] = "idle"
            st_idle = watcher.poll_once()
            self.assertTrue(st_idle.reachable)
            self.assertFalse(st_idle.busy)
            self.assertFalse(pause_ev.is_set())

            mode["state"] = "warming"
            st_warm = watcher.poll_once()
            self.assertTrue(st_warm.busy)
            self.assertTrue(pause_ev.is_set())

            for fail_mode in ("503", "timeout", "unreachable"):
                mode["state"] = fail_mode
                st_fail = watcher.poll_once()
                self.assertFalse(st_fail.reachable)
                self.assertFalse(st_fail.busy)
                self.assertFalse(pause_ev.is_set(), f"Must fail-open on {fail_mode}")

    def test_watcher_real_loopback_http(self) -> None:
        received_auth: list[str] = []

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                received_auth.append(self.headers.get("Authorization", ""))
                body = json.dumps(
                    {"dynamic": {"active_job_id": "pr-7", "queued_jobs": 0, "state": "running"}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tok_file = Path(tmp) / "tok.txt"
                tok_file.write_text("loopback-bearer-abc\n", encoding="utf-8")
                cfg = FuzzerConfig(
                    data_dir=Path(tmp),
                    audit_worker_url=f"http://127.0.0.1:{port}",
                    audit_worker_token_file=tok_file,
                    audit_worker_poll_s=2.0,
                )
                watcher = AuditWorkerWatcher(cfg)
                st = watcher.poll_once()
                self.assertTrue(st.reachable)
                self.assertTrue(st.busy)
                self.assertTrue(watcher.pause_event.is_set())
                self.assertEqual(received_auth, ["Bearer loopback-bearer-abc"])
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)


class CrashVaultAndWebhookTests(unittest.TestCase):
    def test_signature_normalization_strips_volatile_addresses_and_runtime_frames(self) -> None:
        trace_a = (
            "==101==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000001234\n"
            "#0 0x7f1122334455 in __sanitizer::Die() libsanitizer.cpp:12\n"
            "#1 0x7f1122334466 in ConnectBlock(CBlock const&) src/validation.cpp:4120\n"
        )
        trace_b = (
            "==999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000009999\n"
            "#0 0x7faabbccddee in asan_internal_abort() asan_rtl.cpp:99\n"
            "#1 0x7faabbccddff in ConnectBlock(CBlock const&) src/validation.cpp:4120\n"
        )
        sig_a = normalize_crash_signature("libfuzzer", "process_messages", trace_a)
        sig_b = normalize_crash_signature("libfuzzer", "process_messages", trace_b)
        self.assertEqual(sig_a, sig_b)
        self.assertEqual(sig_a, "src/validation.cpp:ConnectBlock")
        self.assertNotIn("0x", sig_a)

        ephyra_trace = (
            "thread 'txgraph_prop' panicked at src/lib.rs:42:5: invariant fee_order failed at 0xdeadbeef\n"
            "EPHYRA_REPLAY=12345:99\n"
        )
        sig_e = normalize_crash_signature("ephyra", "txgraph_model", ephyra_trace)
        self.assertIn("panicked at", sig_e)
        self.assertNotIn("0xdeadbeef", sig_e)

    def test_vault_dedup_redaction_artifacts_and_base64_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = CrashVault(Path(tmp) / "crashes")
            secret_tok = "dummy-gh-secret-value-1234"
            webhook_sec = "https://discord.example.test/api/webhooks/99/secretXYZ"
            env_patch = {
                "GH_TOKEN": secret_tok,
                "FUZZ_LAB_WEBHOOK_URL": webhook_sec,
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                trace = (
                    f"==123==ERROR: AddressSanitizer: SEGV using {secret_tok}\n"
                    f"#0 0x1111 in ParseScript src/script/interpreter.cpp:200\n"
                    f"webhook={webhook_sec}\n"
                )
                rec1, is_new1 = vault.record_crash(
                    engine="libfuzzer",
                    target="script",
                    target_sha="a" * 40,
                    ref_label="pr-10",
                    trace_text=trace,
                    repro_bytes=b"\x01\x02\x03\x04",
                    repro_cmd=f"GH_TOKEN={secret_tok} ./fuzz reproducer.bin",
                )
                self.assertTrue(is_new1)
                self.assertEqual(rec1.seen_count, 1)

                # Same signature from different address/PID deduplicates cleanly
                trace2 = (
                    "==456==ERROR: AddressSanitizer: SEGV\n"
                    "#0 0x9999 in ParseScript src/script/interpreter.cpp:200\n"
                )
                rec2, is_new2 = vault.record_crash(
                    engine="libfuzzer",
                    target="script",
                    target_sha="a" * 40,
                    ref_label="pr-10",
                    trace_text=trace2,
                    repro_bytes=b"\x01\x02\x03\x04",
                )
                self.assertFalse(is_new2)
                self.assertEqual(rec2.crash_id, rec1.crash_id)
                self.assertEqual(rec2.seen_count, 2)

            crash_dir = Path(tmp) / "crashes" / rec1.crash_id
            saved_trace = (crash_dir / "trace.txt").read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, saved_trace)
            self.assertNotIn(webhook_sec, saved_trace)
            self.assertIn("[REDACTED]", saved_trace)
            self.assertNotIn(secret_tok, rec1.repro_cmd)
            self.assertIn("[REDACTED]", rec1.repro_cmd)

            detail_small = vault.get_crash(rec1.crash_id)
            assert detail_small is not None
            self.assertEqual(
                detail_small["base64_payload"],
                base64.b64encode(b"\x01\x02\x03\x04").decode("ascii"),
            )

            # Large reproducer (> 4096 bytes) must NOT embed base64_payload
            large_bytes = b"A" * (MAX_BASE64_REPRO_BYTES + 1)
            rec_big, is_new_big = vault.record_crash(
                engine="afl",
                target="txorphan",
                target_sha="b" * 40,
                ref_label="master",
                trace_text="#0 0x1234 in OrphanFn src/txorphanage.cpp:77\n",
                repro_bytes=large_bytes,
            )
            self.assertTrue(is_new_big)
            detail_big = vault.get_crash(rec_big.crash_id)
            assert detail_big is not None
            self.assertNotIn("base64_payload", detail_big)

            # Artifact allowlist & traversal rejection
            self.assertIsNotNone(vault.get_artifact_path(rec1.crash_id, "trace.txt"))
            self.assertIsNotNone(vault.get_artifact_path(rec1.crash_id, "reproducer.bin"))
            self.assertIsNone(vault.get_artifact_path(rec1.crash_id, "metadata.json"))
            self.assertIsNone(vault.get_artifact_path(rec1.crash_id, "../secret.txt"))
            self.assertIsNone(vault.get_artifact_path("../escape", "trace.txt"))
            self.assertIsNone(vault.get_crash("../escape"))

    def test_discord_webhook_fires_only_on_new_and_sends_metadata_only(self) -> None:
        sent_requests: list[tuple[str, dict[str, str], bytes]] = []

        def fake_post(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
            sent_requests.append((url, dict(headers), body))
            return 204

        with tempfile.TemporaryDirectory() as tmp:
            vault = CrashVault(Path(tmp) / "crashes")
            secret_tok = "sk_live_never_send_this_secret"
            raw_marker = b"RAW_CRASH_BYTES_MARKER_12345"
            b64_marker = base64.b64encode(raw_marker).decode("ascii")
            trace_line = "UNIQUE_STACK_TRACE_LINE_NEVER_TRANSMIT"

            with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": secret_tok}, clear=False):
                rec, is_new = vault.record_crash(
                    engine="libfuzzer",
                    target="block_deserialize",
                    target_sha="c" * 40,
                    ref_label="pr-99",
                    trace_text=(
                        f"{trace_line}\n"
                        "#0 0x1234 in DeserBlock src/primitives/block.h:50\n"
                    ),
                    repro_bytes=raw_marker,
                    repro_cmd=f"DEEPSEEK_API_KEY={secret_tok} ./fuzz",
                )

                wh_url = "https://discord.example.test/api/webhooks/100/tokenABC"
                notifier = DiscordWebhookNotifier(wh_url, http_post_fn=fake_post, sleep_fn=lambda _: None)

                # Must NOT fire when is_new=False
                self.assertFalse(notifier.notify_crash(rec, is_new=False))
                self.assertEqual(len(sent_requests), 0)

                # Must fire when is_new=True
                self.assertTrue(notifier.notify_crash(rec, is_new=True))
                self.assertEqual(len(sent_requests), 1)

                # Empty webhook_url must NOT fire
                silent_notifier = DiscordWebhookNotifier("", http_post_fn=fake_post)
                self.assertFalse(silent_notifier.notify_crash(rec, is_new=True))
                self.assertEqual(len(sent_requests), 1)

            post_url, _hdrs, post_body = sent_requests[0]
            self.assertEqual(post_url, wh_url)
            payload = json.loads(post_body.decode("utf-8"))
            self.assertEqual(set(payload.keys()), {"content"})
            content = payload["content"]

            for expected in (
                rec.crash_id,
                rec.engine,
                rec.target,
                rec.target_sha,
                rec.ref_label,
                rec.signature,
                rec.discovered_at,
            ):
                self.assertIn(expected, content)

            for forbidden in (
                raw_marker.decode("ascii"),
                b64_marker,
                trace_line,
                secret_tok,
                rec.repro_cmd,
            ):
                self.assertNotIn(forbidden, content)


if __name__ == "__main__":
    unittest.main()
