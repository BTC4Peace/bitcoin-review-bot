"""Unit tests for bitcoin-review-bot Discord webhook notifications and deduplication."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_review_bot.config import ConfigError, DirectSyncConfig, WebhookConfig, load_config, resolve_webhook_url
from bitcoin_review_bot.direct_sync import (
    _notify_pr_detected_once,
    _sync_conflict_tracking_issue,
    _update_quota_alert_state,
    load_direct_sync_state,
    save_direct_sync_state,
)
from bitcoin_review_bot.models import PipelineResult, PreflightResult, PullRequestInfo
from bitcoin_review_bot.pipeline import run_review_pipeline
from bitcoin_review_bot.webhook import DiscordWebhookNotifier, validate_webhook_url

_MINIMAL_TOML = """
[repository]
owner_repo = "owner/fork"
clone_dir = "clone"
work_dir = "work"

[pipeline]
audit_a = "deepseek_api"
audit_b = "deepseek_api"
judge = "deepseek_api"

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-v4-pro"
api_url = "https://api.deepseek.com/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"
"""


class WebhookValidationAndConfigTests(unittest.TestCase):
    def test_validate_webhook_url_rules(self) -> None:
        self.assertEqual(
            validate_webhook_url("https://discord.com/api/webhooks/123/abc"),
            "https://discord.com/api/webhooks/123/abc",
        )
        for bad in (
            "",
            "http://discord.com/api/webhooks/123/abc",
            "https://user:pass@discord.com/api/webhooks/123/abc",
            "https://discord.com/api/webhooks/123/abc\n",
            "https://-badhost/webhook",
        ):
            with self.assertRaises(ConfigError):
                validate_webhook_url(bad)

    def test_load_config_webhook_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                _MINIMAL_TOML
                + '\n[webhook]\nurl_env = "MY_WEBHOOK"\ntimeout_s = 12.5\n',
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            assert cfg.webhook is not None
            self.assertEqual(cfg.webhook.url, "")
            self.assertEqual(cfg.webhook.url_env, "MY_WEBHOOK")
            self.assertAlmostEqual(cfg.webhook.timeout_s, 12.5)
            self.assertEqual(
                resolve_webhook_url(
                    cfg.webhook,
                    environ={"MY_WEBHOOK": "https://discord.com/api/webhooks/1/tok"},
                ),
                "https://discord.com/api/webhooks/1/tok",
            )

    def test_load_config_rejects_http_webhook_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(
                _MINIMAL_TOML + '\n[webhook]\nurl = "http://example.com/hook"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path)


class DiscordWebhookNotifierTests(unittest.TestCase):
    def test_notify_methods_and_secret_redaction(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8")), "headers": headers})
            return 204

        secret_tok = "ghp_superSecretTokenValue123456"
        hook_url = "https://discord.com/api/webhooks/111/secretHookPart999"
        notifier = DiscordWebhookNotifier(
            hook_url,
            extra_secrets=(secret_tok,),
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        self.assertTrue(
            notifier.notify_pr_detected(
                source="P1 upstream merge",
                ref_label="abcdef123456",
                title=f"Merge #123 with {secret_tok}",
                url="https://github.com/bitcoin/bitcoin/commit/abcdef123456",
                mode="cherry_picked",
            )
        )
        self.assertTrue(
            notifier.notify_pr_posted(
                pr_url="https://github.com/org/repo/pull/77",
                title="[Review] Merge #123",
                pr_number=77,
                is_draft=True,
                action="opened",
                mode="auto_resolved",
                help_wanted=True,
            )
        )
        self.assertTrue(
            notifier.notify_rolling_issue(
                target_repo="org/repo",
                issue_number=88,
                action="updated",
                pending_count=2,
                recent_titles=("Merge #111", "Merge #222"),
            )
        )
        self.assertTrue(
            notifier.notify_quota_blocked(details=f"deepseek_api low balance ({hook_url})")
        )

        self.assertEqual(len(sent), 4)
        for item in sent:
            content = item["payload"]["content"]
            self.assertNotIn(secret_tok, content)
            self.assertNotIn("secretHookPart999", content)

        self.assertIn("Started work on P1 upstream merge", sent[0]["payload"]["content"])
        self.assertIn("Opened Draft PR #77 (help-wanted)", sent[1]["payload"]["content"])
        self.assertIn("Rolling conflict issue #88 updated", sent[2]["payload"]["content"])
        self.assertIn("below configured margin", sent[3]["payload"]["content"])

    def test_retries_on_429_and_500(self) -> None:
        attempts = {"n": 0}

        def flaky_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            attempts["n"] += 1
            return 500 if attempts["n"] < 3 else 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            max_retries=2,
            http_post_fn=flaky_post,
            sleep_fn=lambda _: None,
        )
        self.assertTrue(notifier.notify_quota_blocked(details="low quota"))
        self.assertEqual(attempts["n"], 3)

    def test_disabled_when_url_empty(self) -> None:
        called = False

        def post_fn(*args: Any, **kwargs: Any) -> int:
            nonlocal called
            called = True
            return 204

        notifier = DiscordWebhookNotifier("", http_post_fn=post_fn)
        self.assertFalse(notifier.enabled)
        self.assertFalse(notifier.notify_quota_blocked(details="low"))
        self.assertFalse(called)


class DirectSyncWebhookHooksTests(unittest.TestCase):
    def test_quota_alert_deduplication_and_reset(self) -> None:
        messages: list[str] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            messages.append(json.loads(body.decode("utf-8"))["content"])
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "direct_sync_state.json"
            state = load_direct_sync_state(state_path)

            # First outage -> notifies once
            _update_quota_alert_state(
                notifier, state, state_path, blocked=True, details="deepseek balance $0.10 < $0.50"
            )
            self.assertEqual(len(messages), 1)
            self.assertTrue(state["webhook_quota_alert_active"])

            # Repeated 5-minute poll while still blocked -> suppressed
            reloaded = load_direct_sync_state(state_path)
            self.assertTrue(reloaded["webhook_quota_alert_active"])
            _update_quota_alert_state(
                notifier, reloaded, state_path, blocked=True, details="deepseek balance $0.10 < $0.50"
            )
            self.assertEqual(len(messages), 1)

            # Recovery resets latch; next outage notifies again
            _update_quota_alert_state(notifier, reloaded, state_path, blocked=False)
            self.assertFalse(reloaded["webhook_quota_alert_active"])
            _update_quota_alert_state(
                notifier, reloaded, state_path, blocked=True, details="agy 5h quota 5% < 30%"
            )
            self.assertEqual(len(messages), 2)

    def test_pr_detected_dedup_and_quota_suppression(self) -> None:
        messages: list[str] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            messages.append(json.loads(body.decode("utf-8"))["content"])
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "direct_sync_state.json"
            state = load_direct_sync_state(state_path)

            _notify_pr_detected_once(
                notifier,
                state,
                state_path,
                ref_key="p1:aaa",
                source="P1 upstream merge",
                ref_label="aaa",
                title="Merge #1",
            )
            # Duplicate retry on same ref_key is suppressed
            _notify_pr_detected_once(
                notifier,
                state,
                state_path,
                ref_key="p1:aaa",
                source="P1 upstream merge",
                ref_label="aaa",
                title="Merge #1",
            )
            self.assertEqual(len(messages), 1)

            # Suppressed while quota-blocked
            state["webhook_quota_alert_active"] = True
            _notify_pr_detected_once(
                notifier,
                state,
                state_path,
                ref_key="p1:bbb",
                source="P1 upstream merge",
                ref_label="bbb",
                title="Merge #2",
            )
            self.assertEqual(len(messages), 1)

    def test_rolling_conflict_issue_notifies_on_create_and_update(self) -> None:
        messages: list[str] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            messages.append(json.loads(body.decode("utf-8"))["content"])
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        class _FakeRest:
            def _rest_request(self, method: str, path: str, token: str, **kwargs: Any) -> tuple[int, str]:
                if method == "GET":
                    return 200, "[]"
                if method == "POST":
                    return 201, json.dumps({"number": 42})
                if method == "PATCH":
                    return 200, json.dumps({"number": 42})
                raise AssertionError(f"unexpected {method}")

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "direct_sync_state.json"
            state = load_direct_sync_state(state_path)
            sha = "a" * 40
            state["pending_conflicts"] = {
                sha: {
                    "upstream_base_sha": "b" * 40,
                    "pr_title": "Merge bitcoin/bitcoin#99999: test",
                    "conflict_files": ["src/foo.cpp"],
                    "reason": "conflict",
                    "recorded_at": "2026-12-14T00:00:00Z",
                    "last_attempted_base_sha": "c" * 40,
                }
            }
            ds = DirectSyncConfig(
                target_repo="org/repo",
                app_client_id="Iv1.test",
                app_private_key_path=Path(tmp) / "key.pem",
                fork_repo="org/fork",
            )
            _sync_conflict_tracking_issue(
                ds,
                read_token="tok",
                get_app_token=lambda: "apptok",
                rest_client=_FakeRest(),  # type: ignore[arg-type]
                state=state,
                state_path=state_path,
                target_base_sha="c" * 40,
                secrets=(),
                notifier=notifier,
            )
            self.assertEqual(len(messages), 1)
            self.assertIn("Rolling conflict issue #42 created", messages[0])

            # Now clear conflicts -> should PATCH closed and notify closed
            state["pending_conflicts"] = {}
            _sync_conflict_tracking_issue(
                ds,
                read_token="tok",
                get_app_token=lambda: "apptok",
                rest_client=_FakeRest(),  # type: ignore[arg-type]
                state=state,
                state_path=state_path,
                target_base_sha="d" * 40,
                secrets=(),
                notifier=notifier,
            )
            self.assertEqual(len(messages), 2)
            self.assertIn("Rolling conflict issue #42 closed", messages[1])

    def test_pipeline_distinguishes_llm_quota_vs_worker_preflight_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.toml"
            cfg_path.write_text(_MINIMAL_TOML, encoding="utf-8")
            cfg = load_config(cfg_path)
            pr = PullRequestInfo(
                number=10,
                title="Test PR",
                url="https://github.com/org/repo/pull/10",
                base_ref="master",
                head_ref="feat",
                base_sha="a" * 40,
                head_sha="b" * 40,
                is_cross_repository=False,
            )

            with mock.patch(
                "bitcoin_review_bot.pipeline.run_preflight_checks",
                return_value=(
                    False,
                    [PreflightResult(backend_name="deepseek_api", ok=False, reason="balance too low")],
                ),
            ):
                res_llm = run_review_pipeline(cfg, pr, sync_clone=False)
            self.assertTrue(res_llm.preflight_failed)
            self.assertTrue(res_llm.quota_blocked)

            with mock.patch(
                "bitcoin_review_bot.pipeline.run_preflight_checks",
                return_value=(
                    False,
                    [
                        PreflightResult(backend_name="deepseek_api", ok=True, summary="ok"),
                        PreflightResult(backend_name="audit_worker", ok=False, reason="warming"),
                    ],
                ),
            ):
                res_worker = run_review_pipeline(cfg, pr, sync_clone=False)
            self.assertTrue(res_worker.preflight_failed)
            self.assertFalse(res_worker.quota_blocked)


if __name__ == "__main__":
    unittest.main()
