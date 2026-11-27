"""Unit tests for bitcoin_review_bot.prompt."""

from __future__ import annotations

import unittest

from bitcoin_review_bot.models import TokenUsage
from bitcoin_review_bot.prompt import (
    FINAL_ROUND_NUDGE,
    MAX_GITHUB_COMMENT_CHARS,
    SYNTHESIZER_PROMPT,
    SYSTEM_PROMPT,
    _safe_label,
    assemble_review_markdown,
    detect_help_wanted,
    format_combined_stats_table,
    format_stats_table,
    sanitize_markdown,
)


class PromptTests(unittest.TestCase):
    def test_prompt_constants_preserve_hardened_markers(self) -> None:
        self.assertIn("<commit_metadata>", SYSTEM_PROMPT)
        self.assertIn("<diff_stat>", SYSTEM_PROMPT)
        self.assertIn('<diff mode="...">', SYSTEM_PROMPT)
        self.assertIn("TRUNCATED", SYSTEM_PROMPT)
        self.assertIn("Triage: help-wanted", SYSTEM_PROMPT)
        self.assertIn("Triage: routine", SYSTEM_PROMPT)

        self.assertIn("<audit_a>", SYNTHESIZER_PROMPT)
        self.assertIn("<audit_b>", SYNTHESIZER_PROMPT)
        self.assertIn("Cross-Audit Reconciliation", SYNTHESIZER_PROMPT)
        self.assertIn("Triage: help-wanted", SYNTHESIZER_PROMPT)

        self.assertEqual(
            FINAL_ROUND_NUDGE,
            "You have reached the tool-call limit. Please write your final structured Markdown audit now.",
        )
        self.assertEqual(MAX_GITHUB_COMMENT_CHARS, 65_000)

    def test_sanitize_markdown(self) -> None:
        raw = (
            "Hello! ![pixel](https://evil.test/p.png) "
            "<img src='https://evil.test/x.gif'> <IMG SRC=x> </img> "
            "Keep [safe link](https://bitcoin.org) and Done!"
        )
        cleaned = sanitize_markdown(raw)
        self.assertNotIn("![", cleaned)
        self.assertIn("[pixel](https://evil.test/p.png)", cleaned)
        self.assertNotIn("<img", cleaned.lower())
        self.assertIn("&lt;img src='https://evil.test/x.gif'>", cleaned)
        self.assertIn("&lt;IMG SRC=x>", cleaned)
        self.assertIn("&lt;/img>", cleaned)
        self.assertIn("[safe link](https://bitcoin.org)", cleaned)
        self.assertIn("Done!", cleaned)

        # Multi-bang prefix bypasses must not leave a live ![ image
        for payload in (
            "!![tracker](https://evil.test/p.png)",
            "!!![tracker](https://evil.test/p.png)",
            "!![![inner](https://evil.test/1.png)](https://evil.test/2.png)",
        ):
            out = sanitize_markdown(payload)
            self.assertNotIn("![", out, msg=f"Failed to neutralize {payload!r}: {out!r}")

        self.assertEqual(sanitize_markdown("Wait!! Keep [link](https://bitcoin.org)!"), "Wait!! Keep [link](https://bitcoin.org)!")

    def test_sanitize_markdown_strips_file_urls_and_local_repo_paths(self) -> None:
        repo_root = "C:/Users/alice/.gemini/scratch/bot/data/clone"
        raw = (
            "Bug in [README.md](file:///C:/Users/alice/.gemini/scratch/bot/data/clone/contrib/seeds/README.md#L13-L21) "
            "and [`makeseeds.py`](file:///C:/Users/alice/outside/secret.py#L6) "
            "and bare file:///C:/Users/alice/.gemini/scratch/bot/data/clone/src/validation.cpp#L42 "
            "and external file:///etc/passwd "
            "and raw C:\\Users\\alice\\.gemini\\scratch\\bot\\data\\clone\\src\\net.cpp "
            "while keeping [upstream](https://github.com/bitcoin/bitcoin/pull/36818)."
        )
        cleaned = sanitize_markdown(raw, repo_root=repo_root)
        self.assertNotIn("file://", cleaned.lower())
        self.assertNotIn("alice", cleaned.lower())
        self.assertNotIn("/etc/passwd", cleaned)
        self.assertIn("`contrib/seeds/README.md#L13-L21`", cleaned)
        self.assertIn("`makeseeds.py`", cleaned)
        self.assertIn("`src/validation.cpp#L42`", cleaned)
        self.assertIn("[local-path-redacted]", cleaned)
        self.assertIn("src\\net.cpp", cleaned)
        self.assertIn("[upstream](https://github.com/bitcoin/bitcoin/pull/36818)", cleaned)

        # Without repo_root, file:// URLs are still stripped cleanly
        no_root = sanitize_markdown("See [README.md](file:///home/bob/repo/README.md#L1) now.")
        self.assertEqual(no_root, "See `README.md` now.")

    def test_detect_help_wanted(self) -> None:
        self.assertTrue(detect_help_wanted("6. Verdict\nTriage: help-wanted\n"))
        self.assertFalse(detect_help_wanted("6. Verdict\nTriage: routine\n"))
        self.assertTrue(detect_help_wanted("- **Triage**: `help-wanted`"))
        self.assertTrue(detect_help_wanted("- **Triage:** `help-wanted`"))
        self.assertFalse(detect_help_wanted("## Triage: routine"))
        self.assertFalse(detect_help_wanted("### `Triage`: `routine`"))
        self.assertTrue(detect_help_wanted("### - **Triage**: **`help-wanted`**"))
        self.assertFalse(detect_help_wanted("### - **Triage**: **`routine`**"))
        self.assertTrue(detect_help_wanted("- ### Triage: help-wanted"))
        self.assertFalse(detect_help_wanted("Triage: help-wanted\n- ### Triage: routine"))
        self.assertTrue(detect_help_wanted("1. Triage: help-wanted"))
        self.assertTrue(detect_help_wanted("1) Triage: help-wanted"))
        self.assertTrue(detect_help_wanted("> Triage: help-wanted"))
        self.assertFalse(detect_help_wanted("> - ### Triage: routine"))
        self.assertTrue(detect_help_wanted("> - ### Triage: help-wanted"))
        self.assertTrue(detect_help_wanted("*Triage*: help-wanted"))
        self.assertFalse(detect_help_wanted("#" * 50 + " not triage"))
        self.assertFalse(detect_help_wanted(">" * 50 + " not triage"))

        # Underscore Markdown emphasis and [Bug] override
        self.assertTrue(detect_help_wanted("Triage: _help-wanted_"))
        self.assertTrue(detect_help_wanted("Triage: __help-wanted__"))
        self.assertTrue(detect_help_wanted("10. **Triage:** _help-wanted_"))
        self.assertFalse(detect_help_wanted("Triage: _routine_"))
        self.assertFalse(detect_help_wanted("Found [Bug] in code.\nTriage: _routine_"))

        # Hyphenated / word suffixes must NOT match
        self.assertFalse(detect_help_wanted("Triage: help-wanted-ish"))
        self.assertFalse(detect_help_wanted("Triage: help-wanted-extra"))
        self.assertFalse(detect_help_wanted("Triage: help-wanted_extra"))
        self.assertTrue(detect_help_wanted("Triage: help-wanted\nTriage: routine-ish"))
        self.assertFalse(detect_help_wanted("Triage: routine2"))
        self.assertFalse(detect_help_wanted("Triage: routine_2"))

        # Last Triage line wins
        self.assertFalse(detect_help_wanted("Triage: help-wanted\nActually:\nTriage: routine"))
        self.assertTrue(detect_help_wanted("Triage: routine\nWait:\nTriage: help-wanted"))

        # Fallback to case-sensitive [Bug] when no Triage line exists
        self.assertTrue(detect_help_wanted("Found **[Bug]** in validation."))
        self.assertTrue(detect_help_wanted("Found [ Bug ] in validation."))
        self.assertFalse(detect_help_wanted("Found [bug] lowercase only."))
        self.assertFalse(detect_help_wanted("Only [Nit] found."))

    def test_safe_label(self) -> None:
        self.assertEqual(_safe_label("Audit A|inject\n", r"[^a-zA-Z0-9 ._-]"), "Audit Ainject")
        self.assertEqual(_safe_label("!!!", r"[^a-zA-Z0-9._-]"), "unknown")

    def test_format_stats_table(self) -> None:
        usage = TokenUsage(prompt=10_000, cache_hit=2_500, completion=1_200, reasoning=300, total=11_500)
        table = format_stats_table("Audit A|bad", "deepseek-chat`x", usage, 12.34, 4)
        self.assertIn("| Stage | Model | Input Tokens | Cache Hit | Output | Reasoning | Total | Rounds | Latency |", table)
        self.assertIn("| Audit Abad | `deepseek-chatx` | 10,000 | 2,500 (25%) | 1,200 | 300 | 11,500 | 4 | 12.3s |", table)

        zero_table = format_stats_table("Audit B", "gemini-neon", TokenUsage(), 0.5, 1)
        self.assertIn("0 (0%)", zero_table)

    def test_format_combined_stats_table(self) -> None:
        empty = format_combined_stats_table([])
        self.assertEqual(len(empty.splitlines()), 2)

        single = format_combined_stats_table(
            [("Audit A", "deepseek-chat", TokenUsage(prompt=100, cache_hit=50, completion=20, total=120), 1.0, 2)]
        )
        self.assertNotIn("**Total**", single)
        self.assertEqual(len(single.splitlines()), 3)

        multi = format_combined_stats_table(
            [
                ("Audit A", "deepseek-chat", TokenUsage(prompt=1000, cache_hit=500, completion=200, reasoning=50, total=1250), 10.0, 3),
                ("Audit B", "gemini-neon", TokenUsage(prompt=2000, cache_hit=1000, completion=300, reasoning=0, total=2300), 15.2, 4),
                ("Synthesis", "gemini-neon", TokenUsage(prompt=3000, cache_hit=0, completion=400, reasoning=100, total=3500), 8.3, 2),
            ]
        )
        lines = multi.splitlines()
        self.assertEqual(len(lines), 6)
        self.assertIn("| **Total** | — | **6,000** | **1,500 (25%)** | **900** | **150** | **7,050** | **9** | **33.5s** |", lines[-1])

    def test_assemble_review_markdown_and_caps(self) -> None:
        stats = format_stats_table("Audit A", "deepseek-chat", TokenUsage(prompt=10, total=10), 1.2, 1)
        md = assemble_review_markdown("  ![img](https://x) Good review  ", stats, banner="> Fallback banner")
        self.assertTrue(md.startswith("> Fallback banner\n\n"))
        self.assertNotIn("![img]", md)
        self.assertIn("<summary>📊 Token Usage & Review Stats</summary>", md)
        self.assertLessEqual(len(md), MAX_GITHUB_COMMENT_CHARS)

        # Banner is also sanitized against Markdown/HTML tracking pixels
        banner_md = assemble_review_markdown(
            "Clean body",
            stats,
            banner="!![b](https://evil.test/b.png) <img src=x> Fallback banner",
        )
        self.assertNotIn("![", banner_md)
        self.assertNotIn("<img", banner_md.lower())
        self.assertIn("&lt;img src=x>", banner_md)

        # Exceeding default 65_000 chars
        huge = "A" * 70_000
        truncated_default = assemble_review_markdown(huge, stats)
        self.assertLessEqual(len(truncated_default), MAX_GITHUB_COMMENT_CHARS)
        self.assertIn("... [review truncated to fit GitHub comment limit]", truncated_default)

        # Tiny max_chars safety clamp
        tiny = assemble_review_markdown("Hello world " * 50, stats, max_chars=400)
        self.assertLessEqual(len(tiny), 400)


if __name__ == "__main__":
    unittest.main()
