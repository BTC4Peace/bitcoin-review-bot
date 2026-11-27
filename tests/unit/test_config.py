"""Unit tests for bitcoin_review_bot.config and bitcoin_review_bot.models."""

from __future__ import annotations

import json
import tempfile
import textwrap
import unittest
from pathlib import Path

from bitcoin_review_bot.config import (
    BotConfig,
    ConfigError,
    NtfyConfig,
    load_config,
    resolve_ntfy_topic,
    resolve_secret,
)
from bitcoin_review_bot.models import (
    DiffPayload,
    PipelineResult,
    PullRequestInfo,
    StageRequest,
    StageResult,
    TokenUsage,
)


def _write_toml(directory: Path, content: str, name: str = "config.toml") -> Path:
    path = directory / name
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return path


_BASE_VALID_TOML = """
[repository]
owner_repo = "BTC4Peace/bitcoin-agentic-workflow"
clone_dir = "./clones/bitcoin"
work_dir = "./work"

[ntfy]
url = "https://ntfy.example.com/"
topic = "btc-review-wakeup"

[pipeline]
audit_a = "deepseek_api"
audit_b = "agy_cli"
judge = "agy_cli"

[backends.deepseek_api]
kind = "deepseek_api"
model = "deepseek-chat"
api_url = "https://api.deepseek.com/v1/chat/completions"
api_key_env = "DEEPSEEK_API_KEY"

[backends.agy_cli]
kind = "agy_cli"
model = "gemini-neon"
cli_path = "agy"
extra_args = ["--model", "gemini-neon"]
sandbox = true
"""


class ConfigTests(unittest.TestCase):
    def test_load_valid_config_defaults_and_path_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "etc"
            cfg_dir.mkdir()
            cfg_path = _write_toml(cfg_dir, _BASE_VALID_TOML)

            cfg = load_config(cfg_path)
            self.assertIsInstance(cfg, BotConfig)
            self.assertEqual(cfg.repository.owner_repo, "BTC4Peace/bitcoin-agentic-workflow")
            self.assertEqual(cfg.repository.clone_dir, (cfg_dir / "clones" / "bitcoin").resolve())
            self.assertEqual(cfg.repository.work_dir, (cfg_dir / "work").resolve())
            self.assertEqual(
                cfg.repository.clone_url,
                "https://github.com/BTC4Peace/bitcoin-agentic-workflow.git",
            )
            self.assertEqual(cfg.repository.queue_label, "needs-audit")
            self.assertEqual(cfg.repository.reviewed_label, "audited")
            self.assertEqual(cfg.repository.help_wanted_label, "help wanted")
            self.assertEqual(cfg.repository.diff_exclude_paths, (":!src/qt/locale/*.ts",))
            self.assertEqual(cfg.repository.max_diff_bytes, 200_000)
            self.assertEqual(cfg.repository.max_draft_bytes, 60_000)
            self.assertEqual(cfg.repository.github_token_env, "GH_TOKEN")

            self.assertEqual(cfg.ntfy.url, "https://ntfy.example.com")
            self.assertEqual(cfg.ntfy.topic, "btc-review-wakeup")
            self.assertEqual(cfg.ntfy.token_env, "NTFY_TOKEN")
            self.assertEqual(cfg.ntfy.socket_timeout_s, 90.0)
            self.assertEqual(cfg.ntfy.reconnect_initial_s, 2.0)
            self.assertEqual(cfg.ntfy.reconnect_max_s, 120.0)

            self.assertEqual(cfg.pipeline.max_rounds_src, 16)
            self.assertEqual(cfg.pipeline.max_rounds_other, 10)
            self.assertEqual(cfg.pipeline.synth_max_rounds_src, 10)
            self.assertEqual(cfg.pipeline.synth_max_rounds_other, 8)
            self.assertEqual(cfg.pipeline.max_comment_chars, 65_000)
            self.assertTrue(cfg.pipeline.fallback_on_failure)

            self.assertIsInstance(cfg.backends["agy_cli"].cli_path, str)
            self.assertEqual(cfg.backends["agy_cli"].cli_path, "agy")
            self.assertEqual(cfg.backends["agy_cli"].extra_args, ("--model", "gemini-neon"))
            self.assertTrue(cfg.backends["agy_cli"].sandbox)

    def test_tilde_expansion_and_explicit_clone_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            toml_text = _BASE_VALID_TOML.replace(
                'owner_repo = "BTC4Peace/bitcoin-agentic-workflow"',
                'owner_repo = "user.name/repo.js"',
            ).replace(
                'clone_dir = "./clones/bitcoin"',
                'clone_dir = "~/btc-clones/bitcoin"\nclone_url = "file:///tmp/upstream.git"',
            )
            cfg_path = _write_toml(root, toml_text)
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.repository.owner_repo, "user.name/repo.js")
            self.assertEqual(cfg.repository.clone_dir, Path("~/btc-clones/bitcoin").expanduser().resolve())
            self.assertEqual(cfg.repository.clone_url, "file:///tmp/upstream.git")

            for valid_clone_url in (
                "git@github.com:org/repo.git",
                "ssh://git@github.com/org/repo.git",
                "git://github.com/org/repo.git",
                r"C:\repos\bitcoin",
            ):
                with self.subTest(valid_clone_url=valid_clone_url):
                    toml_u = _BASE_VALID_TOML.replace(
                        'work_dir = "./work"',
                        f'work_dir = "./work"\nclone_url = {json.dumps(valid_clone_url)}',
                    )
                    cfg_u = load_config(_write_toml(root, toml_u, "valid_url.toml"))
                    self.assertEqual(cfg_u.repository.clone_url, valid_clone_url)

    def test_http_ntfy_url_allowed_and_empty_token_env_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            toml_text = _BASE_VALID_TOML.replace(
                'url = "https://ntfy.example.com/"',
                'url = "http://127.0.0.1:8080/"\ntoken_env = ""',
            )
            cfg = load_config(_write_toml(Path(tmp), toml_text))
            self.assertEqual(cfg.ntfy.url, "http://127.0.0.1:8080")
            self.assertEqual(cfg.ntfy.token_env, "")

    def test_missing_and_invalid_toml_raise_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ConfigError) as ctx:
                load_config(root / "does-not-exist.toml")
            self.assertIsInstance(ctx.exception, ValueError)

            bad = _write_toml(root, "[repository\nowner_repo = 'a/b'")
            with self.assertRaises(ConfigError):
                load_config(bad)

    def test_rejects_limits_section_and_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with_limits = _BASE_VALID_TOML + "\n[limits]\nmax_rounds_src = 12\n"
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, with_limits, "limits.toml"))

            # Add typo inside [pipeline]
            with_typo = _BASE_VALID_TOML.replace(
                'judge = "agy_cli"',
                'judge = "agy_cli"\nmax_round_src = 12',
            )
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, with_typo, "typo.toml"))

    def test_rejects_work_dir_inside_or_equal_to_clone_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            same = _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./clones/bitcoin"')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, same, "same.toml"))

            nested = _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./clones/bitcoin/sub"')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, nested, "nested.toml"))

            clone_inside_work = _BASE_VALID_TOML.replace(
                'clone_dir = "./clones/bitcoin"',
                'clone_dir = "./work/clones/bitcoin"',
            )
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, clone_inside_work, "clone_inside_work.toml"))

    def test_rejects_bool_on_numeric_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for injection in (
                "max_diff_bytes = true",
                "max_draft_bytes = false",
            ):
                bad = _BASE_VALID_TOML.replace(
                    'work_dir = "./work"',
                    f'work_dir = "./work"\n{injection}',
                )
                with self.assertRaises(ConfigError):
                    load_config(_write_toml(root, bad, "bool_repo.toml"))

            for injection in (
                "max_rounds_src = true",
                "audit_soft_timeout_s = false",
            ):
                bad = _BASE_VALID_TOML.replace(
                    'judge = "agy_cli"',
                    f'judge = "agy_cli"\n{injection}',
                )
                with self.assertRaises(ConfigError):
                    load_config(_write_toml(root, bad, "bool_pipe.toml"))

            bad_ntfy = _BASE_VALID_TOML.replace(
                'topic = "btc-review-wakeup"',
                'topic = "btc-review-wakeup"\nsocket_timeout_s = true',
            )
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, bad_ntfy, "bool_ntfy.toml"))

    def test_rejects_invalid_urls_topics_env_names_and_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = [
                ("owner_repo", _BASE_VALID_TOML.replace("BTC4Peace/bitcoin-agentic-workflow", "not_a_repo")),
                ("owner_repo_dotdot_owner", _BASE_VALID_TOML.replace("BTC4Peace/bitcoin-agentic-workflow", "../evil")),
                ("owner_repo_dots", _BASE_VALID_TOML.replace("BTC4Peace/bitcoin-agentic-workflow", "./.")),
                ("owner_repo_dotdot_repo", _BASE_VALID_TOML.replace("BTC4Peace/bitcoin-agentic-workflow", "foo/..")),
                ("owner_repo_dot_repo", _BASE_VALID_TOML.replace("BTC4Peace/bitcoin-agentic-workflow", "foo/.")),
                ("clone_url_flag", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "--upload-pack=evil"')),
                ("clone_url_ext", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ext::sh -c evil"')),
                ("clone_url_fd_double", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "fd::17,18"')),
                ("clone_url_fd", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "fd:17"')),
                ("clone_url_remote_ext", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "remote-ext::sh -c evil"')),
                ("clone_url_ssh_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ssh://-oProxyCommand=evil/repo.git"')),
                ("clone_url_ssh_user_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "ssh://git@-oProxyCommand=evil/repo.git"')),
                ("clone_url_scp_space", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "git@github.com:org/repo with space.git"')),
                ("clone_url_scp_dash_host", _BASE_VALID_TOML.replace('work_dir = "./work"', 'work_dir = "./work"\nclone_url = "git@-evil.com:org/repo.git"')),
                ("ntfy_ftp", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "ftp://ntfy.example.com")),
                ("ntfy_invalid_ipv6", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "https://[invalid")),
                ("ntfy_hostless_at", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "https://@")),
                ("ntfy_hostless_user_at", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "https://user:@")),
                ("ntfy_ctrl_nul", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "https://ntfy.example.com/\\u0000")),
                ("ntfy_ctrl_del", _BASE_VALID_TOML.replace("https://ntfy.example.com/", "https://ntfy.example.com/\\u007f")),
                ("ntfy_topic_slash", _BASE_VALID_TOML.replace("btc-review-wakeup", "bad/topic")),
                ("ntfy_topic_backslash", _BASE_VALID_TOML.replace("btc-review-wakeup", "bad\\\\topic")),
                ("ntfy_topic_dot", _BASE_VALID_TOML.replace("btc-review-wakeup", ".")),
                ("ntfy_topic_dotdot", _BASE_VALID_TOML.replace("btc-review-wakeup", "..")),
                ("ntfy_topic_ctrl_nul", _BASE_VALID_TOML.replace("btc-review-wakeup", "btc\\u0000topic")),
                ("ntfy_topic_ctrl_del", _BASE_VALID_TOML.replace("btc-review-wakeup", "btc\\u007ftopic")),
                ("ntfy_reconnect", _BASE_VALID_TOML.replace('topic = "btc-review-wakeup"', 'topic = "btc-review-wakeup"\nreconnect_initial_s = 30.0\nreconnect_max_s = 10.0')),
                ("api_http", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "http://api.deepseek.com/v1/chat/completions")),
                ("api_invalid_ipv6", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://[invalid")),
                ("api_hostless_at", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://@")),
                ("api_ctrl_nul", _BASE_VALID_TOML.replace("https://api.deepseek.com/v1/chat/completions", "https://api.deepseek.com/\\u0000")),
                ("inline_secret", _BASE_VALID_TOML.replace("DEEPSEEK_API_KEY", "sk-1234567890")),
                ("unknown_backend", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "missing_backend"')),
                ("bad_timeout_order", _BASE_VALID_TOML.replace('judge = "agy_cli"', 'judge = "agy_cli"\naudit_soft_timeout_s = 500.0\naudit_hard_timeout_s = 400.0')),
                ("nan_timeout", _BASE_VALID_TOML.replace('topic = "btc-review-wakeup"', 'topic = "btc-review-wakeup"\nsocket_timeout_s = nan')),
            ]
            for idx, (label, content) in enumerate(cases):
                with self.subTest(label=label):
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(_write_toml(root, content, f"case_{idx}.toml"))
                    self.assertIs(type(ctx.exception), ConfigError)

    def test_resolve_secret(self) -> None:
        env = {"MY_KEY": "  secret-val \n", "EMPTY_KEY": "   "}
        self.assertEqual(resolve_secret("MY_KEY", environ=env, required=True), "secret-val")
        self.assertEqual(resolve_secret("MISSING", environ=env, required=False), "")
        self.assertEqual(resolve_secret("", environ=env, required=False), "")
        with self.assertRaises(ConfigError):
            resolve_secret("MISSING", environ=env, required=True)
        with self.assertRaises(ConfigError):
            resolve_secret("EMPTY_KEY", environ=env, required=True)
        with self.assertRaises(ConfigError):
            resolve_secret("sk-inline-secret", environ=env, required=False)

    def test_ntfy_topic_env_config_and_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Omitting literal topic defaults to topic_env = "NTFY_TOPIC"
            toml_env_only = _BASE_VALID_TOML.replace('topic = "btc-review-wakeup"\n', "")
            cfg = load_config(_write_toml(root, toml_env_only, "topic_env_default.toml"))
            self.assertEqual(cfg.ntfy.topic, "")
            self.assertEqual(cfg.ntfy.topic_env, "NTFY_TOPIC")

            self.assertEqual(
                resolve_ntfy_topic(cfg.ntfy, environ={"NTFY_TOPIC": "  secret-topic-42 \n"}),
                "secret-topic-42",
            )
            with self.assertRaises(ConfigError):
                resolve_ntfy_topic(cfg.ntfy, environ={})
            with self.assertRaises(ConfigError):
                resolve_ntfy_topic(cfg.ntfy, environ={"NTFY_TOPIC": "bad/topic"})
            with self.assertRaises(ConfigError):
                resolve_ntfy_topic(cfg.ntfy, environ={"NTFY_TOPIC": ".."})

            # Both topic omitted and topic_env empty must fail validation
            toml_no_topic = _BASE_VALID_TOML.replace('topic = "btc-review-wakeup"', 'topic_env = ""')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, toml_no_topic, "no_topic.toml"))

            # Inline topic value in topic_env must be rejected
            toml_bad_env = _BASE_VALID_TOML.replace('topic = "btc-review-wakeup"', 'topic_env = "btc-review-wakeup"')
            with self.assertRaises(ConfigError):
                load_config(_write_toml(root, toml_bad_env, "bad_topic_env.toml"))

            # Explicit literal topic takes precedence when provided
            literal_cfg = NtfyConfig(url="https://ntfy.example.com", topic="inline-topic", topic_env="NTFY_TOPIC")
            self.assertEqual(resolve_ntfy_topic(literal_cfg, environ={}), "inline-topic")

    def test_models_contracts(self) -> None:
        u1 = TokenUsage(prompt=100, cache_hit=40, completion=20, reasoning=5, total=120, api_calls=1, tool_calls=2)
        u2 = TokenUsage(prompt=50, cache_hit=10, completion=10, reasoning=0, total=60)
        u1.add(u2)
        self.assertEqual(u1.prompt, 150)
        self.assertEqual(u1.cache_hit, 50)
        self.assertEqual(u1.completion, 30)
        self.assertEqual(u1.total, 180)
        self.assertEqual(u1.api_calls, 1)
        self.assertEqual(u1.tool_calls, 2)

        payload_src = DiffPayload(
            base_sha="aaaaaaa",
            merge_sha="bbbbbbb",
            title="t",
            body="b",
            diff_stat="s",
            diff="d",
            diff_mode="full",
            changed_files=("doc/foo.md", "src/validation.cpp"),
        )
        self.assertTrue(payload_src.touches_src)
        payload_doc = DiffPayload(
            base_sha="aaaaaaa",
            merge_sha="bbbbbbb",
            title="t",
            body="b",
            diff_stat="s",
            diff="d",
            diff_mode="full",
            changed_files=("doc/foo.md", "test/functional/test.py"),
        )
        self.assertFalse(payload_doc.touches_src)

        req = StageRequest(
            stage_name="Audit A",
            mode="audit",
            system_prompt="sys",
            user_content="user",
            repo_root=Path("/repo"),
            work_dir=Path("/work"),
            max_rounds=10,
            soft_timeout_s=300.0,
            hard_timeout_s=400.0,
        )
        res = StageResult(
            stage_name="Audit A",
            backend_name="deepseek_api",
            model="deepseek-chat",
            body="body",
            usage=u1,
            elapsed_s=1.5,
            rounds_used=2,
            help_wanted=False,
            ok=True,
        )
        pr = PullRequestInfo(
            number=42,
            title="[Review] Merge #1",
            url="https://github.com/o/r/pull/42",
            base_ref="review/base-123",
            head_ref="review/merge-123",
            base_sha="a" * 40,
            head_sha="b" * 40,
            is_cross_repository=False,
            labels=("needs-audit",),
        )
        pipe_res = PipelineResult(pr_number=pr.number, audit_a=res)
        self.assertEqual(req.mode, "audit")
        self.assertEqual(pipe_res.pr_number, 42)
        self.assertTrue(pipe_res.ok)


if __name__ == "__main__":
    unittest.main()
