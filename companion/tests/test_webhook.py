"""Unit tests for bitcoin-audit-worker infra error webhook notifications."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from bitcoin_audit_worker.dynamic_runner import DynamicConfig, DynamicJobManager
from bitcoin_audit_worker.git_sync import GitCloneManager
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import parse_args
from bitcoin_audit_worker.webhook import WorkerWebhookNotifier, validate_webhook_url


class WorkerWebhookNotifierTests(unittest.TestCase):
    def test_validate_webhook_url_https_only(self) -> None:
        self.assertEqual(
            validate_webhook_url("https://discord.com/api/webhooks/1/tok"),
            "https://discord.com/api/webhooks/1/tok",
        )
        for bad in (
            "",
            "http://discord.com/api/webhooks/1/tok",
            "https://u:p@discord.com/api/webhooks/1/tok",
            "https://discord.com/api/webhooks/1/tok bad",
        ):
            with self.assertRaises(ValueError):
                validate_webhook_url(bad)

    def test_dedup_window_and_redaction(self) -> None:
        now = [100.0]
        sent: list[str] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append(json.loads(body.decode("utf-8"))["content"])
            return 204

        hook = "https://discord.com/api/webhooks/99/secretTailXYZ"
        notifier = WorkerWebhookNotifier(
            hook,
            dedup_window_s=300.0,
            extra_secrets=("workerBearerSecret",),
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
            monotonic_fn=lambda: now[0],
        )

        self.assertTrue(
            notifier.notify_error(
                category="http_500",
                summary="analyze failed with workerBearerSecret",
                details=f"leaked {hook}",
                dedup_key="k1",
            )
        )
        self.assertEqual(len(sent), 1)
        self.assertNotIn("workerBearerSecret", sent[0])
        self.assertNotIn("secretTailXYZ", sent[0])

        # Duplicate within window is suppressed
        now[0] = 200.0
        self.assertFalse(
            notifier.notify_error(
                category="http_500",
                summary="analyze failed again",
                dedup_key="k1",
            )
        )
        self.assertEqual(len(sent), 1)

        # After cooldown window elapses, alerts again
        now[0] = 450.0
        self.assertTrue(
            notifier.notify_error(
                category="http_500",
                summary="analyze failed after cooldown",
                dedup_key="k1",
            )
        )
        self.assertEqual(len(sent), 2)

    def test_parse_args_reads_webhook_flags(self) -> None:
        cfg = parse_args(
            [
                "--webhook-url",
                "https://discord.com/api/webhooks/1/abc",
                "--webhook-timeout-s",
                "15",
            ]
        )
        self.assertEqual(cfg.webhook_url, "https://discord.com/api/webhooks/1/abc")
        self.assertAlmostEqual(cfg.webhook_timeout_s, 15.0)


class DynamicJobManagerWebhookTests(unittest.TestCase):
    def _make_manager(self, tmp: str, events: list[dict[str, Any]]) -> DynamicJobManager:
        class _Recorder:
            def notify_error(self, **kwargs: Any) -> bool:
                events.append(kwargs)
                return True

        gm = GitCloneManager(Path(tmp) / "clone")
        dcfg = DynamicConfig(
            enabled=False,
            worktree_dir=Path(tmp) / "wt",
            build_dir=Path(tmp) / "b",
            fuzz_build_dir=Path(tmp) / "bf",
            ccache_dir=Path(tmp) / "cc",
            fuzz_corpora_dir=Path(tmp) / "fc",
            tmp_dir=Path(tmp) / "tmp",
        )
        return DynamicJobManager(dcfg, gm, webhook_notifier=_Recorder())

    def test_only_infra_errors_alert_not_normal_pr_test_failures(self) -> None:
        events: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory() as tmp:
            dm = self._make_manager(tmp, events)

            # 1. Normal PR test failure -> NO alert!
            dm._notify_job_infra_outcome(
                "job11111111",
                {
                    "head_sha": "a" * 40,
                    "status": "completed",
                    "all_passed": False,
                    "failure_summary": "ctest_all failed (1/388)",
                    "suites": {"ctest_all": {"ok": False, "error_tail": "assertion failed"}},
                },
            )
            self.assertEqual(events, [])

            # 2. OOM-GUARD kill -> alerts with category=oom_guard
            dm._notify_job_infra_outcome(
                "job22222222",
                {
                    "head_sha": "b" * 40,
                    "status": "completed",
                    "all_passed": False,
                    "suites": {
                        "tsan_verify": {
                            "ok": False,
                            "error_tail": "[OOM-GUARD] Terminated subprocess group",
                        }
                    },
                },
            )
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["category"], "oom_guard")

            # 3. Job timeout -> alerts with category=job_timeout
            dm._notify_job_infra_outcome(
                "job33333333",
                {
                    "head_sha": "c" * 40,
                    "status": "timed_out",
                    "all_passed": False,
                    "failure_summary": "functional_all timed out",
                },
            )
            self.assertEqual(len(events), 2)
            self.assertEqual(events[1]["category"], "job_timeout")

            # 4. Unhandled exception -> alerts with category=job_exception
            dm._notify_job_infra_outcome(
                "job44444444",
                {"head_sha": "d" * 40, "status": "failed"},
                unhandled_exc=RuntimeError("disk full"),
            )
            self.assertEqual(len(events), 3)
            self.assertEqual(events[2]["category"], "job_exception")

    def test_rag_engine_calls_on_error_cb_when_dataset_missing(self) -> None:
        errors: list[tuple[str, str]] = []
        with tempfile.TemporaryDirectory() as tmp:
            re_engine = RagEngine(
                Path(tmp) / "rag_idx",
                bugs_jsonl_path=Path(tmp) / "does_not_exist.jsonl",
                on_error_cb=lambda s, d: errors.append((s, d)),
            )
            status = re_engine.start(async_=False)
            self.assertEqual(status["state"], "error")
            self.assertEqual(len(errors), 1)


if __name__ == "__main__":
    unittest.main()
