"""Base provider abstractions and multi-round tool-loop runner."""

from __future__ import annotations

import re
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bitcoin_review_bot.http_client import HTTP_TIMEOUT_SECONDS
from bitcoin_review_bot.models import TokenUsage
from bitcoin_review_bot.prompt import FINAL_ROUND_NUDGE, sanitize_markdown
from bitcoin_review_bot.tools import execute_tool

DEFAULT_MAX_TOOL_ROUNDS = 10
MAX_ALLOWED_TOOL_ROUNDS = 20
MAX_TOOL_CALLS_PER_ROUND = 10

_LEAKED_TOOL_MARKUP_DETECT_RE = re.compile(
    r"<\s*/?\s*(?:"
    r"[\uff5c|]DSML[\uff5c|]"
    r"|[\uff5c|]tool[\u2581_](?:calls?[\u2581_](?:begin|end)|sep)[\uff5c|]"
    r"|tool_calls?\b"
    r"|function_calls?\b"
    r"|invoke(?:\b|\s+name\s*=)"
    r"|parameter(?:\b|\s+name\s*=)"
    r"|function\s*="
    r"|call\s*:"
    r"|arg_key\b"
    r"|arg_value\b"
    r")"
    r"|[\uff5c|]DSML[\uff5c|]"
    r"|[\uff5c|]tool[\u2581_](?:calls?[\u2581_](?:begin|end)|sep)[\uff5c|]"
    r"|\{\s*\"(?:name|tool|function)\"\s*:\s*\"(?:read_file|grep_code|list_dir)\""
    r"|(?:^|\n)\s*(?:read_file|grep_code|list_dir)\s*\(\s*(?:\{|path\s*=|pattern\s*=)"
    r"|(?:^|\n)\s*(?:```(?:json)?\s*\n)?\{\s*\"(?:path|pattern)\"\s*:[^\n{}]*(?:\"start_line\"|\"end_line\"|\"max_results\"|\"glob\"|\}\s*(?:```)?\s*$)",
    re.IGNORECASE,
)
_LEAKED_TOOL_BLOCKS_RE = re.compile(
    r"<\s*[\uff5c|]DSML[\uff5c|]function_calls\b[^>]*>.*?<\s*/\s*[\uff5c|]DSML[\uff5c|]function_calls\s*>"
    r"|<\s*[\uff5c|]DSML[\uff5c|]invoke\b[^>]*>.*?<\s*/\s*[\uff5c|]DSML[\uff5c|]invoke\s*>"
    r"|<\s*[\uff5c|]tool[\u2581_]calls[\u2581_]begin[\uff5c|]\s*>.*?<\s*[\uff5c|]tool[\u2581_]calls[\u2581_]end[\uff5c|]\s*>"
    r"|<\s*[\uff5c|]tool[\u2581_]call[\u2581_]begin[\uff5c|]\s*>.*?<\s*[\uff5c|]tool[\u2581_]call[\u2581_]end[\uff5c|]\s*>"
    r"|<\s*tool_calls?\b[^>]*>.*?<\s*/\s*tool_calls?\s*>"
    r"|<\s*function_calls?\b[^>]*>.*?<\s*/\s*function_calls?\s*>"
    r"|<\s*invoke\b[^>]*>.*?<\s*/\s*invoke\s*>"
    r"|<\s*parameter\b[^>]*>.*?<\s*/\s*parameter\s*>"
    r"|<\s*function\s*=[^>]*>.*?<\s*/\s*function\s*>"
    r"|<\s*call\s*:[^>]*>.*?<\s*/\s*call\s*>"
    r"|<\s*arg_key\b[^>]*>.*?<\s*/\s*arg_key\s*>"
    r"|<\s*arg_value\b[^>]*>.*?<\s*/\s*arg_value\s*>"
    r"|<\s*/\s*(?:[\uff5c|]DSML[\uff5c|][^>]*|tool_calls?\b[^>]*|function_calls?\b[^>]*|invoke\b[^>]*|parameter\b[^>]*|function\b[^>]*|call\b[^>]*|arg_key\b[^>]*|arg_value\b[^>]*)>"
    r"|<\s*[\uff5c|]DSML[\uff5c|][^>]*(?:>.*$|$)"
    r"|<\s*[\uff5c|]tool[\u2581_](?:calls?[\u2581_](?:begin|end)|sep)[\uff5c|][^>]*(?:>.*$|$)"
    r"|<\s*tool_calls?\b[^>]*(?:>.*$|$)"
    r"|<\s*function_calls?\b[^>]*(?:>.*$|$)"
    r"|<\s*invoke\b[^>]*(?:>.*$|$)"
    r"|<\s*parameter\b[^>]*(?:>.*$|$)"
    r"|<\s*function\s*=[^>]*(?:>.*$|$)"
    r"|<\s*call\s*:[^>]*(?:>.*$|$)"
    r"|<\s*(?:arg_key|arg_value)\b[^>]*(?:>.*$|$)"
    r"|<\s*/\s*(?:[\uff5c|]DSML[\uff5c|]|tool_calls?\b|function_calls?\b|invoke\b|parameter\b|function\b|call\b|arg_key\b|arg_value\b)[^>]*$"
    r"|(?:[\uff5c|]DSML[\uff5c|]|[\uff5c|]tool[\u2581_](?:calls?[\u2581_](?:begin|end)|sep)[\uff5c|]).*$"
    r"|(?:^|\n)\s*```(?:json)?\s*\n\s*\{\s*\"(?:name|tool|function)\"\s*:\s*\"(?:read_file|grep_code|list_dir)\".*?(?:\n\s*```|$)"
    r"|(?:^|\n)\s*\{\s*\"(?:name|tool|function)\"\s*:\s*\"(?:read_file|grep_code|list_dir)\".*$"
    r"|(?:^|\n)\s*(?:read_file|grep_code|list_dir)\s*\(\s*(?:\{|path\s*=|pattern\s*=).*$"
    r"|(?:^|\n)\s*(?:```(?:json)?\s*\n)?\{\s*\"(?:path|pattern)\"\s*:[^\n{}]*(?:\"start_line\"|\"end_line\"|\"max_results\"|\"glob\"|\}\s*(?:```)?\s*$).*$",
    re.IGNORECASE | re.DOTALL,
)
_REVIEW_HEADING_RE = re.compile(r"(?m)^#{1,3}\s+\S")
_TRIAGE_LINE_RE = re.compile(r"(?im)^\s*[*_`]{0,3}Triage[*_`]{0,3}\s*:")
_META_VERDICT_LINE_RE = re.compile(r"(?im)^\s*(?:#{1,6}\s+)?[*_`]{0,3}Meta[- ]Verdict[*_`]{0,3}\s*:")


def _looks_like_leaked_stub(cleaned_text: str) -> bool:
    """Return True when post-strip text is empty or only a short fragment without review structure."""
    if not cleaned_text:
        return True
    if cleaned_text.startswith("{"):
        # Allow legitimate structured JSON outputs (e.g. conflict resolver),
        # but never exempt leaked repo tool-call JSON fragments.
        if has_leaked_tool_markup(cleaned_text):
            return True
        return False
    if cleaned_text.lower() in ("none.", "none"):
        return False
    if (
        _REVIEW_HEADING_RE.search(cleaned_text)
        or _TRIAGE_LINE_RE.search(cleaned_text)
        or _META_VERDICT_LINE_RE.search(cleaned_text)
    ):
        return False
    return len(cleaned_text) < 300


def has_leaked_tool_markup(text: str) -> bool:
    """Return True when text contains raw leaked DSML or tool-call XML tags."""
    if not text:
        return False
    return bool(_LEAKED_TOOL_MARKUP_DETECT_RE.search(text))


def strip_leaked_tool_markup(text: str) -> str:
    """Strip leaked DSML / <tool_call> / <function_calls> XML markup from model output."""
    if not text or not has_leaked_tool_markup(text):
        return text
    cleaned = _LEAKED_TOOL_BLOCKS_RE.sub("", text)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    args: dict[str, Any] | str


@dataclass(slots=True)
class TurnResult:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: TokenUsage = field(default_factory=TokenUsage)
    model: str = ""
    raw_assistant: Any = None
    finish_reason: str = ""


@dataclass(frozen=True, slots=True)
class ProviderRunResult:
    text: str
    usage: TokenUsage
    model: str
    rounds_used: int
    elapsed_s: float


class BaseProvider(ABC):
    """Abstract multi-round LLM provider interface."""

    @abstractmethod
    def init_conversation(self, system_prompt: str, user_content: str) -> None:
        """Initialize conversation state with system prompt and user content."""

    @abstractmethod
    def call_turn(
        self,
        *,
        allow_tools: bool,
        timeout_s: float | None = None,
        deadline_monotonic: float | None = None,
    ) -> TurnResult:
        """Execute a single model turn."""

    @abstractmethod
    def append_tool_results(
        self,
        turn: TurnResult,
        results: list[tuple[ToolCall, str]],
    ) -> None:
        """Append assistant tool-call turn and tool outputs to conversation state."""

    @abstractmethod
    def append_final_nudge(self, nudge_text: str) -> None:
        """Append final instruction forcing a direct Markdown audit without tools."""


def _preview_args(args: object) -> str:
    if isinstance(args, str):
        return args[:120]
    try:
        import json

        return json.dumps(args, sort_keys=True)[:120]
    except TypeError:
        return str(args)[:120]


def run_provider_stage(
    provider: BaseProvider,
    *,
    repo_root: Path,
    system_prompt: str,
    user_content: str,
    mode: str = "audit",
    max_rounds: int = DEFAULT_MAX_TOOL_ROUNDS,
    max_tool_calls_per_round: int = MAX_TOOL_CALLS_PER_ROUND,
    soft_timeout_s: float = 330.0,
    hard_timeout_s: float = 420.0,
    default_model: str = "",
    stage_label: str = "provider",
    clock: Callable[[], float] = time.monotonic,
) -> ProviderRunResult:
    """Run a multi-round tool-calling LLM stage with round/tool caps and timeouts."""
    bounded_rounds = max(1, min(int(max_rounds), MAX_ALLOWED_TOOL_ROUNDS))
    start_time = clock()
    hard_deadline = start_time + hard_timeout_s

    provider.init_conversation(system_prompt, user_content)

    totals = TokenUsage()
    rounds_used = 0
    resolved_model = default_model
    final_content = ""

    for round_idx in range(bounded_rounds + 1):
        now = clock()
        remaining_hard = hard_deadline - now
        if remaining_hard <= 0:
            raise TimeoutError(f"{stage_label} exceeded hard timeout ({hard_timeout_s:.1f}s).")

        elapsed_now = now - start_time
        hit_round_cap = round_idx >= bounded_rounds
        hit_time_cap = elapsed_now >= soft_timeout_s
        allow_tools = (not hit_round_cap) and (not hit_time_cap)

        if not allow_tools:
            reason = (
                f"soft time budget ({elapsed_now:.1f}s >= {soft_timeout_s:.1f}s)"
                if hit_time_cap
                else f"max_rounds ({bounded_rounds})"
            )
            print(
                f"[{stage_label} round {round_idx + 1}] reached {reason}; forcing final audit write.",
                file=sys.stderr,
            )
            provider.append_final_nudge(FINAL_ROUND_NUDGE)

        turn_timeout = min(HTTP_TIMEOUT_SECONDS, remaining_hard)
        turn = provider.call_turn(
            allow_tools=allow_tools,
            timeout_s=turn_timeout,
            deadline_monotonic=hard_deadline,
        )
        rounds_used += 1
        totals.add(turn.usage)
        if turn.model:
            resolved_model = turn.model

        if allow_tools and turn.tool_calls:
            results: list[tuple[ToolCall, str]] = []
            skipped_count = 0
            for idx, call in enumerate(turn.tool_calls):
                if idx >= max_tool_calls_per_round:
                    skipped_count += 1
                    results.append(
                        (call, f"Skipped: max {max_tool_calls_per_round} tool calls per round.")
                    )
                    continue
                if clock() >= hard_deadline:
                    raise TimeoutError(
                        f"{stage_label} exceeded hard timeout ({hard_timeout_s:.1f}s) during tool execution."
                    )
                totals.tool_calls += 1
                print(
                    f"[{stage_label} round {round_idx + 1}] tool: {call.name}({_preview_args(call.args)})",
                    file=sys.stderr,
                )
                output = execute_tool(repo_root, call.name, call.args)
                results.append((call, output))
            if skipped_count:
                print(
                    f"[{stage_label} round {round_idx + 1}] skipped {skipped_count} excess tool call(s) "
                    f"(cap {max_tool_calls_per_round}/round).",
                    file=sys.stderr,
                )
            provider.append_tool_results(turn, results)
            continue

        raw_text = turn.text
        is_raw_json_mode = mode in ("resolve", "repro_json")
        turn_truncated = (turn.finish_reason or "").strip().lower() == "length"
        if is_raw_json_mode:
            # Never run sanitize_markdown() or aggressive _LEAKED_TOOL_BLOCKS_RE on raw JSON/code modes:
            # C++ templates/code inside JSON payloads can match XML/JSON tool patterns and get corrupted.
            final_content = raw_text.strip()
            if turn_truncated:
                remaining_retry = hard_deadline - clock()
                if remaining_retry <= 0:
                    raise RuntimeError(
                        f"{stage_label} output truncated by model max-token limit (finish_reason=length)."
                    )
                print(
                    f"[{stage_label} round {round_idx + 1}] output truncated (finish_reason=length); "
                    "retrying once without tools with concise-completion nudge.",
                    file=sys.stderr,
                )
                provider.append_final_nudge(
                    "Your previous response was truncated by the max-token limit (finish_reason=length). "
                    "Tools are disabled for this final response. Keep reasoning brief and concise, "
                    "and emit ONLY the single complete required raw JSON object directly now."
                )
                retry_turn = provider.call_turn(
                    allow_tools=False,
                    timeout_s=min(HTTP_TIMEOUT_SECONDS, remaining_retry),
                    deadline_monotonic=hard_deadline,
                )
                rounds_used += 1
                totals.add(retry_turn.usage)
                if retry_turn.model:
                    resolved_model = retry_turn.model
                if (retry_turn.finish_reason or "").strip().lower() == "length":
                    raise RuntimeError(
                        f"{stage_label} output truncated by model max-token limit (finish_reason=length) after retry."
                    )
                final_content = retry_turn.text.strip()
            elif not final_content:
                remaining_retry = hard_deadline - clock()
                if remaining_retry > 0:
                    provider.append_final_nudge(
                        "Tools are disabled for this final response. "
                        "Emit ONLY the single required raw JSON object directly now."
                    )
                    retry_turn = provider.call_turn(
                        allow_tools=False,
                        timeout_s=min(HTTP_TIMEOUT_SECONDS, remaining_retry),
                        deadline_monotonic=hard_deadline,
                    )
                    rounds_used += 1
                    totals.add(retry_turn.usage)
                    if retry_turn.model:
                        resolved_model = retry_turn.model
                    if (retry_turn.finish_reason or "").strip().lower() == "length":
                        raise RuntimeError(
                            f"{stage_label} output truncated by model max-token limit (finish_reason=length)."
                        )
                    final_content = retry_turn.text.strip()
            break

        expects_audit_markdown = ("Triage:" in system_prompt) and ("Meta-Verdict:" not in system_prompt)

        if turn_truncated:
            remaining_retry = hard_deadline - clock()
            if remaining_retry <= 0:
                raise RuntimeError(
                    f"{stage_label} output truncated by model max-token limit (finish_reason=length)."
                )
            print(
                f"[{stage_label} round {round_idx + 1}] output truncated (finish_reason=length); "
                "retrying once without tools with concise-completion nudge.",
                file=sys.stderr,
            )
            provider.append_final_nudge(
                "Your previous response was truncated by the max-token limit (finish_reason=length). "
                "Tools are disabled for this final response. Keep reasoning brief and concise, "
                "do NOT emit XML, DSML, JSON, <tool_call>, <function_calls>, <invoke>, or special "
                "tool-call tokens, and emit your complete structured Markdown review directly now."
            )
            retry_turn = provider.call_turn(
                allow_tools=False,
                timeout_s=min(HTTP_TIMEOUT_SECONDS, remaining_retry),
                deadline_monotonic=hard_deadline,
            )
            rounds_used += 1
            totals.add(retry_turn.usage)
            if retry_turn.model:
                resolved_model = retry_turn.model
            if (retry_turn.finish_reason or "").strip().lower() == "length":
                raise RuntimeError(
                    f"{stage_label} output truncated by model max-token limit (finish_reason=length) after retry."
                )
            retry_leaked = has_leaked_tool_markup(retry_turn.text)
            retry_cleaned = (
                strip_leaked_tool_markup(retry_turn.text) if retry_leaked else retry_turn.text
            )
            final_content = sanitize_markdown(retry_cleaned).strip()
            if not final_content or ((retry_leaked or expects_audit_markdown) and _looks_like_leaked_stub(final_content)):
                if retry_leaked:
                    raise RuntimeError(
                        f"{stage_label} emitted leaked tool-call XML without final review."
                    )
                if final_content:
                    raise RuntimeError(
                        f"{stage_label} emitted malformed stub output without final review."
                    )
                raise RuntimeError(f"{stage_label} produced an empty final review.")
            break

        leaked = has_leaked_tool_markup(raw_text)
        cleaned_text = strip_leaked_tool_markup(raw_text) if leaked else raw_text
        final_content = sanitize_markdown(cleaned_text).strip()

        if (leaked or expects_audit_markdown) and _looks_like_leaked_stub(final_content):
            remaining_retry = hard_deadline - clock()
            if remaining_retry > 0:
                if leaked:
                    print(
                        f"[{stage_label} round {round_idx + 1}] leaked tool-call XML without final review; retrying once without tools.",
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"[{stage_label} round {round_idx + 1}] malformed/stub audit output without review structure; retrying once without tools.",
                        file=sys.stderr,
                    )
                provider.append_final_nudge(
                    "Tools are disabled for this final response. Do NOT emit XML, DSML, JSON, "
                    "<tool_call>, <function_calls>, <invoke>, or special tool-call tokens. "
                    "Emit your complete structured Markdown review directly now."
                )
                retry_turn = provider.call_turn(
                    allow_tools=False,
                    timeout_s=min(HTTP_TIMEOUT_SECONDS, remaining_retry),
                    deadline_monotonic=hard_deadline,
                )
                rounds_used += 1
                totals.add(retry_turn.usage)
                if retry_turn.model:
                    resolved_model = retry_turn.model
                if (retry_turn.finish_reason or "").strip().lower() == "length":
                    raise RuntimeError(
                        f"{stage_label} output truncated by model max-token limit (finish_reason=length)."
                    )
                retry_leaked = has_leaked_tool_markup(retry_turn.text)
                retry_cleaned = (
                    strip_leaked_tool_markup(retry_turn.text) if retry_leaked else retry_turn.text
                )
                final_content = sanitize_markdown(retry_cleaned).strip()
                if not final_content or ((retry_leaked or expects_audit_markdown) and _looks_like_leaked_stub(final_content)):
                    if retry_leaked or leaked:
                        raise RuntimeError(
                            f"{stage_label} emitted leaked tool-call XML without final review."
                        )
                    if final_content:
                        raise RuntimeError(
                            f"{stage_label} emitted malformed stub output without final review."
                        )
                    raise RuntimeError(f"{stage_label} produced an empty final review.")
            else:
                if leaked:
                    raise RuntimeError(f"{stage_label} emitted leaked tool-call XML without final review.")
                raise RuntimeError(f"{stage_label} emitted malformed stub output without final review.")
        break

    if not final_content:
        raise RuntimeError(f"{stage_label} produced an empty final review.")

    elapsed_s = max(0.0, clock() - start_time)
    return ProviderRunResult(
        text=final_content,
        usage=totals,
        model=resolved_model,
        rounds_used=rounds_used,
        elapsed_s=elapsed_s,
    )
