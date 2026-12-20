"""Unit tests for bitcoin-review-bot Discord webhook notifications and deduplication."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_review_bot.config import ConfigError, DirectSyncConfig, load_config, resolve_webhook_url
from bitcoin_review_bot.direct_sync import (
    _notify_pr_detected_once,
    _sync_conflict_tracking_issue,
    _update_quota_alert_state,
    load_direct_sync_state,
)
from bitcoin_review_bot.models import PostReviewReport, PreflightResult, PullRequestInfo, TokenUsage
from bitcoin_review_bot.pipeline import run_review_pipeline
from bitcoin_review_bot.webhook import (
    POST_REVIEW_VERDICT_COLORS,
    DiscordWebhookNotifier,
    WebhookNotifier,
    _embed_char_count,
    validate_webhook_url,
)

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


class DiscordEmbedAndPostReviewTests(unittest.TestCase):
    def test_verdict_colors_and_primary_embed_metadata(self) -> None:
        self.assertEqual(
            POST_REVIEW_VERDICT_COLORS,
            {"good": 0x2ECC71, "attention": 0xF1C40F, "flaw": 0xE74C3C},
        )

        for verdict, expected_color in POST_REVIEW_VERDICT_COLORS.items():
            sent: list[dict[str, Any]] = []

            def fake_post(
                url: str,
                body: bytes,
                *,
                headers: dict[str, str],
                timeout: float,
                _sent: list[dict[str, Any]] = sent,
            ) -> int:
                _sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
                return 204

            notifier = DiscordWebhookNotifier(
                "https://discord.com/api/webhooks/111/abc",
                http_post_fn=fake_post,
                sleep_fn=lambda _: None,
            )
            report = PostReviewReport(
                ok=True,
                verdict=verdict,  # type: ignore[arg-type]
                summary_markdown="## 1. Review & Finding Quality\nAll citations verified.",
                model="gemini-4-neon-high",
                backend_name="agy_cli",
                usage=TokenUsage(prompt=1200, completion=300, total=1500),
                elapsed_s=8.5,
                rounds_used=2,
            )
            ok = notifier.notify_post_review_report(
                report,
                pr_url="https://github.com/org/repo/pull/42",
                pr_number=42,
                title="Merge bitcoin/bitcoin#31000",
                action="opened",
                triage="routine",
                dynamic_summary="all passed",
                tokens_summary="1,500 tok",
                worker_health="peak 68C",
            )
            self.assertTrue(ok)
            self.assertEqual(len(sent), 1)
            embed = sent[0]["payload"]["embeds"][0]
            self.assertEqual(embed["color"], expected_color)
            self.assertEqual(embed["url"], "https://github.com/org/repo/pull/42")
            self.assertIn(verdict.upper(), embed["title"])
            self.assertIn("PR #42", embed["title"])
            field_map = {f["name"]: f["value"] for f in embed["fields"]}
            self.assertEqual(field_map["Triage"], "routine")
            self.assertEqual(field_map["Dynamic"], "all passed")
            self.assertEqual(field_map["Tokens"], "1,500 tok")
            self.assertEqual(field_map["Worker Health"], "peak 68C")
            self.assertIn("agy_cli", embed["footer"]["text"])

    def test_redaction_runs_before_capping_and_chunking(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
            return 204

        short_secret = "s3cr"  # 4 chars -> expands to 10-char "[REDACTED]"
        override_url = "https://discord.com/api/webhooks/999/overrideSecretToken"
        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/primarySecretToken",
            extra_secrets=(short_secret,),
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        # Construct strings where expanding "s3cr" -> "[REDACTED]" would push past Discord caps
        # if capping happened before redaction.
        long_title = ("A" * 240) + f" {short_secret} {short_secret} {short_secret}"
        long_field = ("B" * 1015) + f" {short_secret} {override_url}"
        long_summary = ("Word " * 778) + f"{short_secret} {short_secret} {override_url}"

        report = PostReviewReport(
            ok=True,
            verdict="attention",
            summary_markdown=long_summary,
            model=f"model-{short_secret}",
            backend_name="agy_cli",
        )
        ok = notifier.notify_post_review_report(
            report,
            pr_url="https://github.com/org/repo/pull/55",
            pr_number=55,
            title=long_title,
            triage=long_field,
            webhook_url_override=override_url,
            extra_secrets=("extraPerCallSecret",),
        )
        self.assertTrue(ok)
        self.assertGreaterEqual(len(sent), 1)
        for req in sent:
            self.assertEqual(req["url"], override_url)
            embeds = req["payload"]["embeds"]
            self.assertLessEqual(sum(_embed_char_count(e) for e in embeds), 5800)
            for embed in embeds:
                self.assertLessEqual(len(embed.get("title", "")), 256)
                self.assertLessEqual(len(embed.get("description", "")), 3900)
                self.assertLessEqual(len(embed.get("footer", {}).get("text", "")), 2048)
                for f in embed.get("fields", []):
                    self.assertLessEqual(len(f["name"]), 256)
                    self.assertLessEqual(len(f["value"]), 1024)
            raw_json = json.dumps(req["payload"])
            self.assertNotIn(short_secret, raw_json)
            self.assertNotIn("overrideSecretToken", raw_json)
            self.assertNotIn("primarySecretToken", raw_json)

    def test_send_embeds_per_field_caps_and_redacts_all_fields(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/baseSecret",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )
        secret = "tokX"
        ok = notifier.send_embeds(
            [
                {
                    "title": f"{secret} " + ("T" * 400),
                    "description": f"{secret} " + ("D" * 4500),
                    "url": f"https://example.com/{secret}",
                    "footer": {"text": f"{secret} " + ("F" * 2500)},
                    "fields": [
                        {
                            "name": f"{secret} " + ("N" * 300),
                            "value": f"{secret} " + ("V" * 1500),
                            "inline": True,
                        }
                    ],
                }
            ],
            content=f"Head {secret} " + ("C" * 2200),
            extra_secrets=(secret,),
        )
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        payload = sent[0]["payload"]
        self.assertLessEqual(len(payload["content"]), 1950)
        self.assertNotIn(secret, payload["content"])
        embed = payload["embeds"][0]
        self.assertLessEqual(len(embed["title"]), 256)
        self.assertLessEqual(len(embed["description"]), 3900)
        self.assertLessEqual(len(embed["footer"]["text"]), 2048)
        self.assertLessEqual(len(embed["fields"][0]["name"]), 256)
        self.assertLessEqual(len(embed["fields"][0]["value"]), 1024)
        self.assertLessEqual(_embed_char_count(embed), 5800)
        raw = json.dumps(payload)
        self.assertNotIn(secret, raw)
        self.assertNotIn("baseSecret", raw)

    def test_overhead_aware_primary_embed_and_clean_splitting(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        # Heavy metadata overhead (~3650 chars) leaves ~2150 chars for primary description,
        # forcing a clean split across multiple embeds and multiple POSTs (<= 5800 each).
        big_field = "metric=" + ("x" * 850)
        paragraphs = [
            f"Paragraph {idx}: This sentence checks clean boundary splitting without cutting mid-sentence."
            for idx in range(1, 55)
        ]
        long_markdown = "\n\n".join(paragraphs)

        report = PostReviewReport(
            ok=True,
            verdict="flaw",
            summary_markdown=long_markdown,
            model="gemini-4-neon-high",
            backend_name="agy_cli",
            elapsed_s=12.0,
            rounds_used=4,
        )
        ok = notifier.notify_post_review_report(
            report,
            pr_number=77,
            title="Large metadata overhead test",
            triage=big_field,
            dynamic_summary=big_field,
            tokens_summary=big_field,
            worker_health=big_field,
        )
        self.assertTrue(ok)
        self.assertGreaterEqual(len(sent), 2)

        all_embeds: list[dict[str, Any]] = []
        for req in sent:
            batch = req["payload"]["embeds"]
            self.assertLessEqual(len(batch), 10)
            self.assertLessEqual(sum(_embed_char_count(e) for e in batch), 5800)
            all_embeds.extend(batch)

        self.assertGreaterEqual(len(all_embeds), 2)
        self.assertLessEqual(_embed_char_count(all_embeds[0]), 5800)
        for idx, follow in enumerate(all_embeds[1:], start=2):
            self.assertIn(f"(continued {idx}/{len(all_embeds)})", follow["title"])
            self.assertLessEqual(len(follow["description"]), 3900)

        reconstructed = "\n\n".join(e["description"] for e in all_embeds)
        for idx in range(1, 55):
            self.assertIn(
                f"Paragraph {idx}: This sentence checks clean boundary splitting without cutting mid-sentence.",
                reconstructed,
            )

    def test_send_embeds_batches_over_10_embeds_and_content_only_on_first_post(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append(json.loads(body.decode("utf-8")))
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )
        embeds = [{"title": f"Item {i}", "description": f"Body {i}"} for i in range(12)]
        ok = notifier.send_embeds(embeds, content="Batch header")
        self.assertTrue(ok)
        self.assertEqual(len(sent), 2)
        self.assertEqual(len(sent[0]["embeds"]), 10)
        self.assertEqual(len(sent[1]["embeds"]), 2)
        self.assertEqual(sent[0].get("content"), "Batch header")
        self.assertNotIn("content", sent[1])

    def test_http_429_retry_after_on_send_embeds(self) -> None:
        sleeps: list[float] = []
        attempts = {"n": 0}

        def flaky_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise urllib.error.HTTPError(
                    url,
                    429,
                    "Too Many Requests",
                    {"Retry-After": "1.25"},  # type: ignore[arg-type]
                    io.BytesIO(b""),
                )
            return 204

        notifier = DiscordWebhookNotifier(
            "https://discord.com/api/webhooks/111/abc",
            max_retries=2,
            http_post_fn=flaky_post,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(notifier.send_embeds([{"title": "Retry test", "description": "ok"}]))
        self.assertEqual(attempts["n"], 2)
        self.assertEqual(sleeps, [1.25])

    def test_webhook_url_override_works_when_primary_disabled(self) -> None:
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
            return 204

        notifier = DiscordWebhookNotifier(
            "",
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )
        self.assertFalse(notifier.enabled)
        # Without override -> cleanly returns False
        self.assertFalse(notifier.send_embeds([{"title": "Skipped", "description": "none"}]))
        self.assertEqual(len(sent), 0)

        # With override -> delivers even though enabled=False
        override = "https://discord.com/api/webhooks/777/overrideTok"
        report = PostReviewReport(
            ok=False,
            verdict="attention",
            summary_markdown=f"Fallback check mentioning {override}",
            error="quota exhausted",
        )
        self.assertTrue(
            notifier.notify_post_review_report(
                report,
                pr_number=99,
                webhook_url_override=override,
            )
        )
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["url"], override)
        self.assertNotIn("overrideTok", json.dumps(sent[0]["payload"]))

        # Invalid override URL returns False without raising
        self.assertFalse(
            notifier.send_embeds(
                [{"title": "Bad URL", "description": "test"}],
                webhook_url_override="http://insecure.example/hook",
            )
        )

    def test_notify_security_hold_embed_commands_and_redaction(self) -> None:
        self.assertIs(WebhookNotifier, DiscordWebhookNotifier)
        sent: list[dict[str, Any]] = []

        def fake_post(url: str, body: bytes, *, headers: dict[str, str], timeout: float) -> int:
            sent.append({"url": url, "payload": json.loads(body.decode("utf-8"))})
            return 204

        secret = "ghp_holdSecretValue999"
        override_url = "https://discord.com/api/webhooks/888/holdOverrideTok"
        notifier = WebhookNotifier(
            "https://discord.com/api/webhooks/111/primaryHoldTok",
            extra_secrets=(secret,),
            http_post_fn=fake_post,
            sleep_fn=lambda _: None,
        )

        # With PR number -> includes queue-publish-held and queue-rereview override commands
        ok = notifier.notify_security_hold(
            hold_id="20261218T120000Z_pr42_abc123",
            ref_label="PR #42",
            title=f"Fix cluster mempool {secret}",
            outcome="REPRODUCED_REGRESSION",
            reason=f"ASan crash in src/txgraph.cpp ({secret})",
            private_repro_path="/data/work/private_repros/20261218T120000Z_pr42_abc123.md",
            pr_number=42,
            repro_summary=f"bin/test_bitcoin failed with {secret}",
            webhook_url_override=override_url,
            extra_secrets=("perCallSecret77",),
        )
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["url"], override_url)
        embed = sent[0]["payload"]["embeds"][0]
        self.assertEqual(embed["color"], 0xE74C3C)
        self.assertEqual(embed["title"], "[SECURITY HOLD] PR / Commit Held From Public GitHub")
        fields = {f["name"]: f["value"] for f in embed["fields"]}
        self.assertIn("PR #42", fields["Reference"])
        self.assertIn("REPRODUCED_REGRESSION", fields["Calibration"])
        self.assertIn("20261218T120000Z_pr42_abc123.md", fields["Private Bundle"])
        self.assertIn("ASan crash in src/txgraph.cpp", fields["Security Reason"])
        self.assertIn("bin/test_bitcoin failed", fields["Repro Summary"])
        override_cmd_field = fields["Publish Anyway (Operator Override)"]
        self.assertIn(
            "docker exec -u bot bitcoin-review-bot bitcoin-review-bot --config /data/config.toml queue-publish-held 20261218T120000Z_pr42_abc123",
            override_cmd_field,
        )
        self.assertIn(
            "queue-publish-held 20261218T120000Z_pr42_abc123 --include-repro",
            override_cmd_field,
        )
        self.assertIn(
            "queue-rereview 42 --allow-security-publish",
            override_cmd_field,
        )
        raw_json = json.dumps(sent[0]["payload"])
        self.assertNotIn(secret, raw_json)
        self.assertNotIn("holdOverrideTok", raw_json)
        self.assertNotIn("primaryHoldTok", raw_json)

        # Without PR number (e.g. P1 upstream commit) -> omits queue-rereview
        sent.clear()
        ok_p1 = notifier.notify_security_hold(
            hold_id="20261218T120500Z_sha_deadbeef_xyz999",
            ref_label="deadbeef1234",
            title="Merge bitcoin/bitcoin#31500",
            outcome="PRE_EXISTING",
            reason="Pre-existing crash in src/net_processing.cpp",
            private_repro_path="/data/work/private_repros/20261218T120500Z_sha_deadbeef_xyz999.md",
            pr_number=None,
        )
        self.assertTrue(ok_p1)
        fields_p1 = {f["name"]: f["value"] for f in sent[0]["payload"]["embeds"][0]["fields"]}
        self.assertNotIn("Repro Summary", fields_p1)
        self.assertIn("queue-publish-held 20261218T120500Z_sha_deadbeef_xyz999", fields_p1["Publish Anyway (Operator Override)"])
        self.assertNotIn("queue-rereview", fields_p1["Publish Anyway (Operator Override)"])


if __name__ == "__main__":
    unittest.main()
