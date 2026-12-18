"""Isolated python -I child worker entrypoint for API-based reviewer backends."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# Under `python -I`, CWD and PYTHONPATH are ignored; insert only our trusted src/ directory.
_SRC_DIR = str(Path(__file__).resolve().parents[2])
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from bitcoin_review_bot.backends.base import redact_secrets  # noqa: E402
from bitcoin_review_bot.providers import PROVIDERS, create_provider  # noqa: E402
from bitcoin_review_bot.providers.base import (  # noqa: E402
    DEFAULT_MAX_TOOL_ROUNDS,
    run_provider_stage,
)
from bitcoin_review_bot.tools import TOOL_SPECS  # noqa: E402


def _write_result(output_path: Path, payload: dict[str, object]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated API reviewer stage worker.")
    parser.add_argument("--provider-kind", choices=sorted(PROVIDERS.keys()), required=True)
    parser.add_argument("--provider-name", default="")
    parser.add_argument("--api-url", default="")
    parser.add_argument("--model", default="")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--system-file", required=True)
    parser.add_argument("--user-file", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument(
        "--mode",
        choices=("audit", "synthesize", "resolve", "repro_json"),
        default="audit",
    )
    parser.add_argument("--max-rounds", type=int, default=DEFAULT_MAX_TOOL_ROUNDS)
    parser.add_argument("--soft-time-budget", type=float, default=330.0)
    parser.add_argument("--hard-time-budget", type=float, default=420.0)
    args = parser.parse_args(argv)

    output_path = Path(args.output_json)
    api_key = os.environ.get("AI_API_KEY", "").strip()
    if not api_key:
        err = "AI_API_KEY is not set in isolated worker environment."
        _write_result(output_path, {"ok": False, "error": err})
        print(f"Error: {err}", file=sys.stderr)
        return 1

    repo_root = Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        err = f"--repo-root is not a directory: {repo_root}"
        _write_result(output_path, {"ok": False, "error": err})
        print(f"Error: {err}", file=sys.stderr)
        return 1

    try:
        system_prompt = Path(args.system_file).read_text(encoding="utf-8", errors="replace")
        user_content = Path(args.user_file).read_text(encoding="utf-8", errors="replace")

        provider = create_provider(
            args.provider_kind,
            model=args.model,
            api_url=args.api_url,
            api_key=api_key,
            tool_specs=TOOL_SPECS,
            provider_name=args.provider_name or args.provider_kind,
        )
        run_res = run_provider_stage(
            provider,
            repo_root=repo_root,
            system_prompt=system_prompt,
            user_content=user_content,
            mode=args.mode,
            max_rounds=args.max_rounds,
            soft_timeout_s=args.soft_time_budget,
            hard_timeout_s=args.hard_time_budget,
            default_model=args.model or PROVIDERS[args.provider_kind].default_model,
            stage_label=args.provider_name or args.provider_kind,
        )
        _write_result(
            output_path,
            {
                "ok": True,
                "body": run_res.text,
                "model": run_res.model,
                "rounds_used": run_res.rounds_used,
                "elapsed_s": run_res.elapsed_s,
                "usage": {
                    "prompt": run_res.usage.prompt,
                    "cache_hit": run_res.usage.cache_hit,
                    "completion": run_res.usage.completion,
                    "reasoning": run_res.usage.reasoning,
                    "total": run_res.usage.total,
                    "api_calls": run_res.usage.api_calls,
                    "tool_calls": run_res.usage.tool_calls,
                },
                "error": "",
            },
        )
        return 0
    except Exception as exc:
        safe_err = redact_secrets(str(exc), [api_key])
        _write_result(output_path, {"ok": False, "error": safe_err})
        print(f"Error: {safe_err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
