"""Hypothesis property-based tests for prompt, post-review, repro, and redaction parsers."""

from __future__ import annotations

import json
import os
import re
import string
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.backends.base import STRIPPED_SECRET_ENV_KEYS, redact_secrets
from bitcoin_review_bot.fs_utils import strip_code_fences
from bitcoin_review_bot.post_review import _extract_finding_citations, parse_meta_verdict
from bitcoin_review_bot.prompt import (
    _find_closing_backticks,
    assemble_review_markdown,
    ensure_overlap_callout,
    neutralize_github_refs,
    sanitize_markdown,
    strip_leading_review_preamble,
    strip_provenance_tags,
)
from bitcoin_review_bot.repro_verify import (
    extract_candidate_repro_findings,
    parse_repro_writer_json,
)

try:
    from tests.property._profiles import given, hypothesis, st
except ImportError:
    from _profiles import given, hypothesis, st

_SECRET_ALPHABET = string.ascii_letters + string.digits + "_-+=/:."
_IDENT_CHARS = string.ascii_letters + string.digits + "_-"
_CROSS_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+\b")
_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9_.%+:/-])@[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:/[A-Za-z0-9_-]+(?:[._-][A-Za-z0-9_-]+)*)?(?![A-Za-z0-9_-])"
)
_BARE_REF_RE = re.compile(r"(?<![A-Za-z0-9_/&])(?:#|GH-)\d+\b", re.IGNORECASE)
_GH_URL_RE = re.compile(
    r"https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?:issues|pull|discussions)/\d+",
    re.IGNORECASE,
)
_IMG_MD_RE = re.compile(r"!\[")
_HTML_MEDIA_RE = re.compile(r"<\s*/?\s*(?:img|picture|source)\b", re.IGNORECASE)


def _strip_inline_code_spans(line: str) -> str:
    """Remove CommonMark inline backtick spans from a single line."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n and line[i + 1] in ("`", "[", "\\"):
            out.append(line[i : i + 2])
            i += 2
            continue
        if ch == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            close_end = _find_closing_backticks(line, j, j - i)
            if close_end != -1:
                i = close_end
                continue
            out.append(line[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_all_code(text: str) -> str:
    no_fences = strip_code_fences(text)
    return "\n".join(_strip_inline_code_spans(ln) for ln in no_fences.splitlines())


@st.composite
def _markdown_with_refs(draw: st.DrawFn) -> str:
    owner = draw(st.text(alphabet=string.ascii_lowercase + string.digits + "-", min_size=1, max_size=12))
    repo = draw(st.text(alphabet=string.ascii_lowercase + string.digits + "_-", min_size=1, max_size=12))
    num = draw(st.integers(min_value=1, max_value=99999))
    user = draw(st.text(alphabet=string.ascii_lowercase + string.digits, min_size=1, max_size=12))
    tokens = [
        f"{owner}/{repo}#{num}",
        f"@{user}",
        f"@{owner}/{repo}",
        f"#{num}",
        f"GH-{num}",
        f"https://github.com/{owner}/{repo}/pull/{num}",
        f"[PR #{num}](https://github.com/{owner}/{repo}/issues/{num})",
        f'<a href="https://github.com/{owner}/{repo}/issues/{num}">ref</a>',
        f"`{owner}/{repo}#{num}`",
        f"```\n{owner}/{repo}#{num} @{user}\n```",
        f"> Quoted {owner}/{repo}#{num} and @{user}",
        draw(st.text(max_size=60)),
    ]
    chosen = draw(st.lists(st.sampled_from(tokens), min_size=1, max_size=8))
    sep = draw(st.sampled_from([" ", "\n", "\n\n", " — "]))
    return sep.join(chosen)


@st.composite
def _structured_ref_prose(draw: st.DrawFn) -> str:
    owner = draw(st.from_regex(r"[a-z][a-z0-9-]{0,8}", fullmatch=True))
    repo = draw(st.from_regex(r"[a-z][a-z0-9_-]{0,8}", fullmatch=True))
    num = draw(st.integers(min_value=1, max_value=99999))
    user = draw(st.from_regex(r"[a-z][a-z0-9]{0,8}", fullmatch=True))
    word = draw(st.text(alphabet=string.ascii_letters + " .,;:", min_size=1, max_size=20))
    pieces = [
        word,
        f"{owner}/{repo}#{num}",
        f"@{user}",
        f"#{num}",
        f"GH-{num}",
        f"https://github.com/{owner}/{repo}/issues/{num}",
        f"[issue](https://github.com/{owner}/{repo}/issues/{num})",
        f'<a href="https://github.com/{owner}/{repo}/pull/{num}">link</a>',
        f"`inline @{user} {owner}/{repo}#{num}`",
        f"```\nfenced @{user} {owner}/{repo}#{num} #{num}\n```",
        f"> quote {owner}/{repo}#{num} @{user}",
    ]
    chosen = draw(st.lists(st.sampled_from(pieces), min_size=1, max_size=8))
    return "\n".join(chosen)


@unittest.skipIf(hypothesis is None, "hypothesis not installed")
class TestPropertyParsers(unittest.TestCase):
    @given(
        text=st.one_of(st.text(max_size=400), _markdown_with_refs()),
        bare=st.booleans(),
    )
    def test_neutralize_github_refs_crash_free_and_idempotent(self, text: str, bare: bool) -> None:
        out1 = neutralize_github_refs(text, neutralize_bare_refs=bare)
        self.assertIsInstance(out1, str)
        out2 = neutralize_github_refs(out1, neutralize_bare_refs=bare)
        self.assertEqual(out2, out1)

    @given(text=_structured_ref_prose(), bare=st.booleans())
    def test_neutralize_github_refs_no_bare_refs_outside_code(self, text: str, bare: bool) -> None:
        out = neutralize_github_refs(text, neutralize_bare_refs=bare)
        outside = _strip_all_code(out)
        self.assertIsNone(_CROSS_REF_RE.search(outside), msg=f"Leaked cross-ref in: {outside!r}")
        self.assertIsNone(_MENTION_RE.search(outside), msg=f"Leaked mention in: {outside!r}")
        self.assertIsNone(_GH_URL_RE.search(outside), msg=f"Leaked GH URL in: {outside!r}")
        if bare:
            self.assertIsNone(_BARE_REF_RE.search(outside), msg=f"Leaked bare ref in: {outside!r}")

    @given(
        text=st.text(max_size=400),
        use_root=st.booleans(),
    )
    def test_sanitize_markdown_crash_free(self, text: str, use_root: bool) -> None:
        root = Path("/tmp/bitcoin-repo-root") if use_root else None
        out = sanitize_markdown(text, repo_root=root)
        self.assertIsInstance(out, str)

    @given(
        alt=st.text(alphabet=_IDENT_CHARS + " ", max_size=20),
        rel_path=st.from_regex(r"src/[a-z]{1,8}/[a-z]{1,8}\.cpp", fullmatch=True),
        prose=st.text(alphabet=string.ascii_letters + " .,:;", max_size=40),
        tail_code=st.text(alphabet=string.ascii_letters + " _()", max_size=30),
    )
    def test_sanitize_markdown_strips_images_and_local_paths(
        self,
        alt: str,
        rel_path: str,
        prose: str,
        tail_code: str,
    ) -> None:
        repo_root = Path("/tmp/test_bitcoin_root")
        doc = "\n".join(
            [
                prose,
                f"![{alt}](https://example.com/evil.png)",
                '<img src="https://example.com/x.jpg" alt="x">',
                '<picture><source srcset="x.png"></picture>',
                f"[file](file://{repo_root.as_posix()}/{rel_path}#L12)",
                f"bare file://{repo_root.as_posix()}/{rel_path}",
                f"abs {repo_root.as_posix()}/{rel_path}",
                f"```cpp\n// inside code: ![keep](a.png) <img src='k'>\n{tail_code}\n```",
            ]
        )
        out = sanitize_markdown(doc, repo_root=repo_root)
        outside = _strip_all_code(out)
        self.assertIsNone(_IMG_MD_RE.search(outside))
        self.assertIsNone(_HTML_MEDIA_RE.search(outside))
        self.assertNotIn("file://", out.lower())
        self.assertNotIn(repo_root.as_posix() + "/", out)

    @given(
        text=st.text(max_size=400),
        keep_repro=st.booleans(),
        keep_dyn=st.booleans(),
    )
    def test_strip_provenance_tags_crash_free_and_preserves_fences(
        self,
        text: str,
        keep_repro: bool,
        keep_dyn: bool,
    ) -> None:
        out = strip_provenance_tags(
            text,
            keep_repro_verified=keep_repro,
            keep_dynamic_tags=keep_dyn,
        )
        self.assertIsInstance(out, str)

        fence_block = "```markdown\n- **[Bug]** *(code-reading)* inside fence\n```"
        sample = f"- **[Bug]** *(code-reading)* *(repro-verified)* actual issue\n\n{fence_block}\n"
        cleaned = strip_provenance_tags(sample, keep_repro_verified=False)
        self.assertNotIn("*(code-reading)* actual", cleaned)
        self.assertNotIn("*(repro-verified)* actual", cleaned)
        self.assertIn("*(code-reading)* inside fence", cleaned)

    @given(
        preamble=st.text(alphabet=string.ascii_letters + " .,:;!\t", min_size=0, max_size=300),
        body_tail=st.text(max_size=200),
    )
    def test_strip_leading_review_preamble(self, preamble: str, body_tail: str) -> None:
        res_arb = strip_leading_review_preamble(preamble + body_tail)
        self.assertIsInstance(res_arb, str)

        review = f"{preamble}\n\n> **Risk:** Low | **Triage:** `routine`\n> **Findings:** None.\n"
        stripped = strip_leading_review_preamble(review)
        self.assertTrue(stripped.startswith("> **Risk:**"), msg=f"Got: {stripped!r}")

    @given(
        pr_num=st.integers(min_value=1, max_value=99999),
        summary_noise=st.text(alphabet=string.ascii_letters + " .,:;_-", max_size=60),
        arbitrary_body=st.text(max_size=250),
    )
    def test_ensure_overlap_callout_at_most_one_line(
        self,
        pr_num: int,
        summary_noise: str,
        arbitrary_body: str,
    ) -> None:
        res_arb = ensure_overlap_callout(arbitrary_body, summary_noise)
        self.assertIsInstance(res_arb, str)

        base = "> **Risk:** Low | **Triage:** `routine`\n> **Findings:** None.\n\n## Summary\nClean.\n"
        overlap = f"Touches validation.cpp alongside #{pr_num} ({summary_noise})"
        once = ensure_overlap_callout(base, overlap)
        twice = ensure_overlap_callout(once, overlap)
        overlap_lines = [ln for ln in twice.splitlines() if ln.lstrip().startswith("> **Overlaps:**")]
        self.assertLessEqual(len(overlap_lines), 1)
        self.assertEqual(once, twice)

    @given(
        body=st.text(max_size=6000),
        stats_table=st.text(alphabet=string.ascii_letters + string.digits + " |-:.\n", max_size=400),
        banner=st.text(alphabet=string.ascii_letters + string.digits + " >*!_:\n", max_size=200),
        max_chars=st.integers(min_value=2048, max_value=10000),
        secrets_list=st.lists(
            st.text(alphabet=_SECRET_ALPHABET, min_size=8, max_size=32).filter(
                lambda s: s not in "[REDACTED]" and "REDACTED" not in s
            ),
            min_size=1,
            max_size=3,
        ),
    )
    def test_assemble_review_markdown_bounds_and_redaction(
        self,
        body: str,
        stats_table: str,
        banner: str,
        max_chars: int,
        secrets_list: list[str],
    ) -> None:
        injected_body = f"{body}\n" + "\n".join(f"leaked: {sec}" for sec in secrets_list)
        injected_banner = f"{banner} {secrets_list[0]}"
        clean_env = {k: v for k, v in os.environ.items() if k.upper() not in STRIPPED_SECRET_ENV_KEYS}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            assembled = assemble_review_markdown(
                injected_body,
                stats_table,
                banner=injected_banner,
                max_chars=max_chars,
                extra_secrets=secrets_list,
            )
        self.assertLessEqual(len(assembled), max_chars)
        for sec in secrets_list:
            self.assertNotIn(sec, assembled)

    @given(
        text=st.text(max_size=500),
        default=st.sampled_from(["good", "attention", "flaw"]),
    )
    def test_extract_finding_citations_and_parse_meta_verdict(
        self,
        text: str,
        default: str,
    ) -> None:
        citations = _extract_finding_citations(text)
        self.assertIsInstance(citations, list)
        for item in citations:
            self.assertIsInstance(item, tuple)
            self.assertEqual(len(item), 2)
            self.assertIsInstance(item[0], str)
            self.assertIsInstance(item[1], int)
            self.assertNotIsInstance(item[1], bool)

        verdict = parse_meta_verdict(text, default=default)  # type: ignore[arg-type]
        self.assertIn(verdict, {"good", "attention", "flaw"})

    @given(
        raw_text=st.text(max_size=500),
        raw_obj=st.one_of(
            st.none(),
            st.booleans(),
            st.integers(),
            st.lists(st.text(max_size=20), max_size=5),
            st.dictionaries(
                keys=st.sampled_from(
                    [
                        "action",
                        "skip_reason",
                        "mode",
                        "target_file",
                        "test_case_name",
                        "test_code",
                        "includes",
                        "fuzz_target",
                        "input_b64",
                        "input_builder",
                        "security_sensitive",
                        "security_reason",
                    ]
                ),
                values=st.one_of(
                    st.none(),
                    st.booleans(),
                    st.integers(),
                    st.text(max_size=40),
                    st.lists(st.text(max_size=20), max_size=20),
                ),
                max_size=8,
            ),
        ),
    )
    def test_parse_repro_writer_json_only_raises_value_error(
        self,
        raw_text: str,
        raw_obj: object,
    ) -> None:
        for candidate in (raw_text, f"```json\n{json.dumps(raw_obj)}\n```"):
            try:
                parsed = parse_repro_writer_json(candidate)
            except ValueError:
                continue
            self.assertIsInstance(parsed, dict)
            self.assertIn(parsed.get("action"), {"run", "skip"})

    @given(
        judge_body=st.text(max_size=600),
        max_findings=st.integers(min_value=-2, max_value=8),
        require_hw=st.booleans(),
    )
    def test_extract_candidate_repro_findings_bounded(
        self,
        judge_body: str,
        max_findings: int,
        require_hw: bool,
    ) -> None:
        res = extract_candidate_repro_findings(
            judge_body,
            None,
            max_findings=max_findings,
            require_help_wanted=require_hw,
        )
        self.assertIsInstance(res, list)
        self.assertLessEqual(len(res), max(0, max_findings))

    @given(
        prefix=st.text(max_size=100),
        mid=st.text(max_size=100),
        suffix=st.text(max_size=100),
        secret=st.text(
            alphabet=st.characters(blacklist_categories=("Cs", "Cc", "Zs")),
            min_size=8,
            max_size=40,
        ).filter(lambda s: s not in "[REDACTED]" and "REDACTED" not in s),
    )
    def test_redact_secrets_removes_embedded_secret(
        self,
        prefix: str,
        mid: str,
        suffix: str,
        secret: str,
    ) -> None:
        text = f"{prefix}{secret}{mid}{secret}{suffix}"
        clean_env = {k: v for k, v in os.environ.items() if k.upper() not in STRIPPED_SECRET_ENV_KEYS}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            redacted = redact_secrets(text, [secret])
        self.assertNotIn(secret, redacted)


if __name__ == "__main__":
    unittest.main()
