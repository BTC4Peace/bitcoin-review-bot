"""Base provider abstractions and multi-round tool-loop runner."""

from __future__ import annotations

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

        final_content = sanitize_markdown(turn.text).strip()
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
