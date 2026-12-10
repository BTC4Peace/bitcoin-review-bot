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
    r"<\s*/?\s*(?:[\uff5c|]DSML[\uff5c|]|tool_call\b|function_calls\b)",
    re.IGNORECASE,
)
_LEAKED_TOOL_BLOCKS_RE = re.compile(
    r"<\s*[\uff5c|]DSML[\uff5c|]function_calls\b[^>]*>.*?<\s*/\s*[\uff5c|]DSML[\uff5c|]function_calls\s*>"
    r"|<\s*[\uff5c|]DSML[\uff5c|]invoke\b[^>]*>.*?<\s*/\s*[\uff5c|]DSML[\uff5c|]invoke\s*>"
    r"|<\s*tool_call\b[^>]*>.*?<\s*/\s*tool_call\s*>"
    r"|<\s*function_calls\b[^>]*>.*?<\s*/\s*function_calls\s*>"
    r"|<\s*/\s*(?:[\uff5c|]DSML[\uff5c|][^>]*|tool_call\b[^>]*|function_calls\b[^>]*)>"
    r"|<\s*[\uff5c|]DSML[\uff5c|][^>]*(?:>.*$|$)"
    r"|<\s*tool_call\b[^>]*(?:>.*$|$)"
    r"|<\s*function_calls\b[^>]*(?:>.*$|$)"
    r"|<\s*/\s*(?:[\uff5c|]DSML[\uff5c|]|tool_call\b|function_calls\b)[^>]*$",
    re.IGNORECASE | re.DOTALL,
)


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
        leaked = has_leaked_tool_markup(raw_text)
        cleaned_text = strip_leaked_tool_markup(raw_text) if leaked else raw_text
        final_content = sanitize_markdown(cleaned_text).strip()

        if leaked and not final_content:
            remaining_retry = hard_deadline - clock()
            if remaining_retry > 0:
                print(
                    f"[{stage_label} round {round_idx + 1}] leaked tool-call XML without final review; retrying once without tools.",
                    file=sys.stderr,
                )
                provider.append_final_nudge(
                    "Tools are disabled for this final response. Do NOT emit XML, DSML, "
                    "<tool_call>, or <function_calls> tags. Emit your complete Markdown review directly now."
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
                retry_leaked = has_leaked_tool_markup(retry_turn.text)
                retry_cleaned = (
                    strip_leaked_tool_markup(retry_turn.text) if retry_leaked else retry_turn.text
                )
                final_content = sanitize_markdown(retry_cleaned).strip()
                if not final_content:
                    if retry_leaked:
                        raise RuntimeError(
                            f"{stage_label} emitted leaked tool-call XML without final review."
                        )
                    raise RuntimeError(f"{stage_label} produced an empty final review.")
            else:
                raise RuntimeError(f"{stage_label} emitted leaked tool-call XML without final review.")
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
