"""CLI entrypoint for bitcoin-fuzz-lab."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import ConfigError, FuzzerConfig, load_config
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.llm_author.campaign import CampaignManager
from bitcoin_fuzz_lab.llm_author.providers import create_author_backend
from bitcoin_fuzz_lab.process_guard import redact_secrets
from bitcoin_fuzz_lab.scheduler import FuzzLabScheduler
from bitcoin_fuzz_lab.server import build_server, serve_until_stopped


def _load_effective_config(
    config_path: str | None,
    *,
    allow_local_repos: bool = False,
) -> FuzzerConfig:
    cfg_arg: Path | str | None = config_path
    if cfg_arg is None:
        default_cfg = Path("/data/config.toml")
        if default_cfg.is_file():
            cfg_arg = default_cfg
    cfg = load_config(cfg_arg)
    if allow_local_repos and not cfg.allow_local_repos:
        cfg = replace(cfg, allow_local_repos=True)
    return cfg


def _build_parser() -> argparse.ArgumentParser:
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help="Path to TOML configuration file (optional; overlays FUZZ_LAB_* env vars).",
    )
    sub_common.add_argument(
        "--allow-local-repos",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Allow file:// repository URLs (testing/local development only).",
    )

    parser = argparse.ArgumentParser(
        prog="bitcoin-fuzz-lab",
        description="24/7 continuous multi-engine fuzzing and bounded LLM Ephyra harness lab.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to TOML configuration file (optional; overlays FUZZ_LAB_* env vars).",
    )
    parser.add_argument(
        "--allow-local-repos",
        action="store_true",
        default=False,
        help="Allow file:// repository URLs (testing/local development only).",
    )
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser(
        "serve",
        parents=[sub_common],
        help="Start the continuous fuzzing scheduler and HTTP dashboard/API server (default).",
    )
    p_serve.add_argument("--host", default=None, help="Override HTTP listen host.")
    p_serve.add_argument("--port", type=int, default=None, help="Override HTTP listen port.")

    sub.add_parser(
        "status",
        parents=[sub_common],
        help="Print current fuzz lab status JSON.",
    )

    p_credits = sub.add_parser(
        "check-credits",
        parents=[sub_common],
        help="Run zero-token preflight credit/quota check for the configured LLM backend.",
    )
    p_credits.add_argument(
        "--backend",
        default="",
        choices=("", "deepseek_api", "openai_compat", "agy_cli"),
        help="Override llm_backend for credit check.",
    )

    p_camp = sub.add_parser(
        "run-campaign",
        parents=[sub_common],
        help="Run a bounded Part 2 LLM Ephyra harness hill-climbing campaign.",
    )
    p_camp.add_argument("--subsystem", default="", help="Target subsystem crate name.")
    p_camp.add_argument(
        "--backend",
        default="",
        choices=("", "deepseek_api", "openai_compat", "agy_cli"),
        help="Override llm_backend for this campaign.",
    )
    p_camp.add_argument(
        "--force",
        action="store_true",
        help="Run even if llm_enabled=false in config.",
    )

    p_ov = sub.add_parser(
        "override",
        parents=[sub_common],
        help="Start or cancel a temporary PR/branch/SHA fuzzing override.",
    )
    p_ov.add_argument(
        "--action",
        default="start",
        choices=("start", "cancel"),
        help="Override action (default: start).",
    )
    p_ov.add_argument(
        "--ref-type",
        default="branch",
        choices=("pr", "branch", "sha"),
        help="Reference type when starting an override.",
    )
    p_ov.add_argument(
        "--ref",
        default="",
        help="PR number, branch name, or 40-hex commit SHA.",
    )
    p_ov.add_argument(
        "--duration",
        type=int,
        default=3600,
        help="Override duration in seconds (60..86400, default 3600).",
    )

    p_clear = sub.add_parser(
        "clear-cache",
        parents=[sub_common],
        help="Clear selected build/work/ccache directories (preserves crashes & custom harnesses by default).",
    )
    p_clear.add_argument("--ephyra-build", action="store_true")
    p_clear.add_argument("--fuzz-nosan-build", action="store_true")
    p_clear.add_argument("--fuzz-san-build", action="store_true")
    p_clear.add_argument("--afl-build", action="store_true")
    p_clear.add_argument("--hfuzz-build", action="store_true")
    p_clear.add_argument("--valgrind-build", action="store_true")
    p_clear.add_argument("--ccache", action="store_true")
    p_clear.add_argument("--work", action="store_true")
    p_clear.add_argument("--qa-assets", action="store_true")
    p_clear.add_argument("--crashes", action="store_true")
    p_clear.add_argument("--custom-harnesses", action="store_true")

    return parser


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    ns = parser.parse_args(list(argv) if argv is not None else None)
    command = ns.command or "serve"

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    try:
        cfg = _load_effective_config(
            ns.config,
            allow_local_repos=bool(ns.allow_local_repos),
        )
    except (ConfigError, ValueError, OSError) as exc:
        print(f"Configuration error: {redact_secrets(str(exc))}", file=sys.stderr)
        return 2

    if command == "serve":
        if getattr(ns, "host", None):
            cfg = replace(cfg, http_host=str(ns.host))
        if getattr(ns, "port", None) is not None:
            cfg = replace(cfg, http_port=int(ns.port))
        server = build_server(cfg, start_scheduler=True)
        serve_until_stopped(server, install_signals=True)
        return 0

    if command == "status":
        scheduler = FuzzLabScheduler(cfg)
        _print_json(scheduler.status())
        return 0

    if command == "check-credits":
        try:
            backend = create_author_backend(cfg, backend_override=ns.backend)
            res = backend.check_credits(force=True)
        except Exception as exc:
            _print_json({"ok": False, "error": redact_secrets(str(exc))})
            return 1
        _print_json(res.to_dict())
        return 0 if res.ok else 1

    if command == "run-campaign":
        vault = CrashVault(cfg.crashes_dir)
        mgr = CampaignManager(cfg, vault)
        try:
            result = mgr.run_campaign(
                subsystem=ns.subsystem,
                backend_name=ns.backend,
                force=bool(ns.force),
            )
        except Exception as exc:
            _print_json({"ok": False, "error": redact_secrets(str(exc))})
            return 1
        _print_json(asdict(result))
        return 0 if result.status in ("promoted", "completed") else 1

    if command == "override":
        scheduler = FuzzLabScheduler(cfg)
        try:
            if ns.action == "cancel":
                ov = scheduler.cancel_override()
                _print_json({"ok": True, "action": "cancel", "override": ov})
                return 0
            ov = scheduler.start_override(
                ref_type=ns.ref_type,
                ref=ns.ref,
                duration_s=ns.duration,
            )
            _print_json({"ok": True, "action": "start", "override": ov})
            return 0
        except ValueError as exc:
            _print_json({"ok": False, "error": redact_secrets(str(exc))})
            return 2

    if command == "clear-cache":
        scheduler = FuzzLabScheduler(cfg)
        clear_res = scheduler.clear_cache(
            clear_ephyra_build=bool(ns.ephyra_build),
            clear_fuzz_nosan_build=bool(ns.fuzz_nosan_build),
            clear_fuzz_san_build=bool(ns.fuzz_san_build),
            clear_afl_build=bool(ns.afl_build),
            clear_hfuzz_build=bool(ns.hfuzz_build),
            clear_valgrind_build=bool(ns.valgrind_build),
            clear_ccache=bool(ns.ccache),
            clear_work=bool(ns.work),
            clear_qa_assets=bool(ns.qa_assets),
            clear_crashes=bool(ns.crashes),
            clear_custom_harnesses=bool(ns.custom_harnesses),
        )
        _print_json(clear_res)
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
