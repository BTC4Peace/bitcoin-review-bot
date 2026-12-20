"""Ephyra Rust property-based testing engine (cluster-mempool + custom harnesses)."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.engines.base import EngineSlotResult
from bitcoin_fuzz_lab.process_guard import clean_fuzz_env, run_guarded_subprocess
from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier

logger = logging.getLogger("bitcoin_fuzz_lab.engines.ephyra")

TIER1_SUITES: tuple[str, ...] = ("txgraph_model", "txgraph_meta", "cluster_lin")
TIER2_SUITES: tuple[str, ...] = ("mempool_cluster", "mini_miner_prop")

_REPLAY_RE = re.compile(r"(EPHYRA_REPLAY=[^\s]+)")
_PANIC_RE = re.compile(r"(panicked at[^\n]+|invariant[^\n]*failed[^\n]*)", re.IGNORECASE)
_TESTS_RUN_RE = re.compile(r"(\d+)\s+passed;\s+(\d+)\s+failed")
_EPHYRA_CASES_RE = re.compile(r"(?:ran|executed|cases)\s*[:=]?\s*(\d+)", re.IGNORECASE)


def parse_ephyra_counterexamples(output: str) -> list[dict[str, str]]:
    """Extract shrunk counterexample traces and EPHYRA_REPLAY tokens from cargo/ephyra output."""
    text = output or ""
    if not text.strip():
        return []

    findings: list[dict[str, str]] = []
    lines = text.splitlines()
    replay_tokens = _REPLAY_RE.findall(text)

    # Group failure sections around EPHYRA_REPLAY or panicked at / thread '...' panicked
    blocks: list[list[str]] = []
    current: list[str] = []
    in_failure = False
    for line in lines:
        low = line.lower()
        if (
            "panicked at" in low
            or "ephyra_replay=" in low
            or "counterexample" in low
            or "minimal failing" in low
            or ("failures:" in low and "test result:" not in low)
        ):
            if not in_failure:
                in_failure = True
                current = [line]
            else:
                if "ephyra_replay=" in low and current and any("ephyra_replay=" in c.lower() for c in current):
                    blocks.append(current)
                    current = [line]
                else:
                    current.append(line)
        elif in_failure:
            if line.strip() == "" and len(current) >= 3:
                blocks.append(current)
                current = []
                in_failure = False
            else:
                current.append(line)
                if len(current) >= 40:
                    blocks.append(current)
                    current = []
                    in_failure = False
    if current:
        blocks.append(current)

    for idx, blk in enumerate(blocks):
        blk_text = "\n".join(blk).strip()
        replays = _REPLAY_RE.findall(blk_text)
        replay_line = "\n".join(replays) if replays else (
            replay_tokens[idx] if idx < len(replay_tokens) else ""
        )
        findings.append(
            {
                "trace_text": blk_text,
                "replay_text": replay_line or blk_text,
            }
        )

    if not findings and replay_tokens:
        for tok in replay_tokens:
            findings.append({"trace_text": tok, "replay_text": tok})

    return findings


def _parse_ephyra_execs(output: str, fallback_tests: int) -> int:
    m_cases = _EPHYRA_CASES_RE.search(output or "")
    if m_cases:
        return int(m_cases.group(1))
    m_res = _TESTS_RUN_RE.search(output or "")
    if m_res:
        passed = int(m_res.group(1))
        failed = int(m_res.group(2))
        if passed + failed > 0:
            return fallback_tests if fallback_tests > 0 else (passed + failed)
    return 0


def _extract_llvm_cov_line_pct(cov_json: dict[str, Any]) -> float | None:
    data = cov_json.get("data")
    if not isinstance(data, list) or not data:
        return None
    totals = data[0].get("totals") if isinstance(data[0], dict) else None
    if not isinstance(totals, dict):
        return None
    lines_info = totals.get("lines")
    if not isinstance(lines_info, dict):
        return None
    pct = lines_info.get("percent")
    if isinstance(pct, (int, float)):
        return round(float(pct), 2)
    return None


def _emit_ephyra_coverage(
    *,
    config: FuzzerConfig,
    target: str,
    suite_dir: Path,
    build_dir: Path,
    env: dict[str, str],
    profraw_dir: Path,
    preempt_event: threading.Event | None,
    stop_event: threading.Event | None,
) -> float | None:
    """Run cov_report or llvm-profdata + llvm-cov to write JSON + HTML into /data/coverage/."""
    cov_out_dir = Path(config.coverage_dir) / "ephyra" / target
    cov_out_dir.mkdir(parents=True, exist_ok=True)
    json_path = cov_out_dir / "coverage.json"
    html_dir = cov_out_dir / "html"

    cov_report_bin = shutil.which("cov_report")
    if not cov_report_bin:
        cand = Path(config.ephyra_dir) / "scripts" / "cov_report"
        if cand.is_file():
            cov_report_bin = str(cand)

    if cov_report_bin:
        res = run_guarded_subprocess(
            [
                cov_report_bin,
                "--suite-dir",
                str(suite_dir),
                "--build-dir",
                str(build_dir),
                "--profraw-dir",
                str(profraw_dir),
                "--json-out",
                str(json_path),
                "--html-out",
                str(html_dir),
            ],
            cwd=suite_dir,
            env=env,
            timeout_s=120.0,
            low_priority=True,
            max_ram_gb=float(config.max_ram_gb),
            min_host_free_ram_gb=float(config.min_host_free_ram_gb),
            preempt_event=preempt_event,
            stop_event=stop_event,
        )
        if json_path.is_file():
            try:
                parsed = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    pct = _extract_llvm_cov_line_pct(parsed)
                    if pct is not None:
                        return pct
                    if isinstance(parsed.get("coverage_pct"), (int, float)):
                        return round(float(parsed["coverage_pct"]), 2)
            except (OSError, json.JSONDecodeError):
                pass
        if res.returncode == 0 and res.output:
            m = re.search(r"(\d+(?:\.\d+)?)%", res.output)
            if m:
                return round(float(m.group(1)), 2)

    profraws = sorted(profraw_dir.glob("*.profraw"))
    if not profraws:
        return None
    llvm_profdata = shutil.which("llvm-profdata-20") or shutil.which("llvm-profdata")
    llvm_cov = shutil.which("llvm-cov-20") or shutil.which("llvm-cov")
    if not llvm_profdata or not llvm_cov:
        return None

    merged_prof = profraw_dir / "merged.profdata"
    m_res = run_guarded_subprocess(
        [llvm_profdata, "merge", "-sparse", *[str(p) for p in profraws], "-o", str(merged_prof)],
        cwd=suite_dir,
        env=env,
        timeout_s=60.0,
        low_priority=True,
        max_ram_gb=float(config.max_ram_gb),
        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
        preempt_event=preempt_event,
        stop_event=stop_event,
    )
    if m_res.returncode != 0 or not merged_prof.is_file():
        return None

    # Locate compiled test binary inside CARGO_TARGET_DIR
    cargo_target_dir = Path(env.get("CARGO_TARGET_DIR", str(Path(config.work_dir) / "ephyra_target")))
    deps_dir = cargo_target_dir / "release" / "deps"
    test_bins = [
        p
        for p in (sorted(deps_dir.glob(f"{target}*")) if deps_dir.is_dir() else [])
        if p.is_file() and os.access(p, os.X_OK) and p.suffix in ("", ".exe")
    ]
    if not test_bins:
        return None
    primary_bin = test_bins[0]

    exp_res = run_guarded_subprocess(
        [llvm_cov, "export", str(primary_bin), f"-instr-profile={merged_prof}"],
        cwd=suite_dir,
        env=env,
        timeout_s=60.0,
        low_priority=True,
        max_ram_gb=float(config.max_ram_gb),
        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
        preempt_event=preempt_event,
        stop_event=stop_event,
    )
    exported_pct: float | None = None
    if exp_res.returncode == 0 and exp_res.output.strip():
        try:
            cov_json = json.loads(exp_res.output)
            if isinstance(cov_json, dict):
                json_path.write_text(json.dumps(cov_json), encoding="utf-8")
                exported_pct = _extract_llvm_cov_line_pct(cov_json)
        except (OSError, json.JSONDecodeError):
            pass

    html_dir.mkdir(parents=True, exist_ok=True)
    run_guarded_subprocess(
        [
            llvm_cov,
            "show",
            str(primary_bin),
            f"-instr-profile={merged_prof}",
            "--format=html",
            f"--output-dir={html_dir}",
        ],
        cwd=suite_dir,
        env=env,
        timeout_s=90.0,
        low_priority=True,
        max_ram_gb=float(config.max_ram_gb),
        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
        preempt_event=preempt_event,
        stop_event=stop_event,
    )
    return exported_pct


def _safe_symlink(link_path: Path, target_path: Path) -> None:
    """Create or atomically retarget a symlink (no-op on platforms denying symlinks)."""
    if not target_path.exists():
        return
    try:
        if link_path.is_symlink() or link_path.exists():
            if link_path.is_symlink() and link_path.resolve() == target_path.resolve():
                return
            if link_path.is_dir() and not link_path.is_symlink():
                shutil.rmtree(link_path)
            else:
                link_path.unlink()
        link_path.symlink_to(target_path, target_is_directory=target_path.is_dir())
    except OSError:
        pass


def _prepare_ephyra_bitcoin_links(config: FuzzerConfig, worktree_dir: Path | None) -> Path:
    """Populate /data/work/ephyra_bitcoin/{src,build_ephyra_cov,build_ephyra_san} symlinks.

    brunoerg/ephyra's cluster-mempool build.rs and scripts/build_workers.sh resolve
    ../../../../bitcoin (symlinked to /data/work/ephyra_bitcoin in the container image).
    """
    bridge = Path(config.work_dir) / "ephyra_bitcoin"
    bridge.mkdir(parents=True, exist_ok=True)
    wt = worktree_dir if worktree_dir is not None else (Path(config.worktrees_dir) / "master")
    _safe_symlink(bridge / "src", wt / "src")
    _safe_symlink(bridge / "build_ephyra_cov", Path(config.data_dir) / "build_ephyra_cov")
    _safe_symlink(bridge / "build_ephyra_san", Path(config.data_dir) / "build_ephyra_san")
    return bridge


def _ensure_ephyra_tier2_workers(
    *,
    config: FuzzerConfig,
    suite_dir: Path,
    target_sha: str,
    env: dict[str, str],
    preempt_event: threading.Event | None,
    stop_event: threading.Event | None,
) -> tuple[bool, str]:
    """Build Tier 2 cluster_worker_{san,cov} binaries when scripts/build_workers.sh is present."""
    script = suite_dir / "scripts" / "build_workers.sh"
    if not script.is_file():
        return True, ""
    san_dir = Path(config.data_dir) / "build_ephyra_san"
    cov_dir = Path(config.data_dir) / "build_ephyra_cov"
    if not (san_dir.is_dir() and cov_dir.is_dir()):
        return True, ""

    stamp_file = Path(config.work_dir) / "ephyra_suite_target" / ".workers_sha"
    worker_bin = suite_dir / "target" / "workers" / "cluster_worker_san"
    if (
        target_sha
        and worker_bin.is_file()
        and stamp_file.is_file()
        and stamp_file.read_text(encoding="utf-8", errors="replace").strip() == target_sha
    ):
        return True, ""

    res = run_guarded_subprocess(
        ["bash", str(script)],
        cwd=suite_dir,
        env=env,
        timeout_s=600.0,
        low_priority=True,
        max_ram_gb=float(config.max_ram_gb),
        min_host_free_ram_gb=float(config.min_host_free_ram_gb),
        preempt_event=preempt_event,
        stop_event=stop_event,
    )
    if res.returncode != 0:
        return False, (res.output[-2000:] if res.output else "build_workers.sh failed")
    if target_sha:
        try:
            stamp_file.parent.mkdir(parents=True, exist_ok=True)
            stamp_file.write_text(target_sha, encoding="utf-8")
        except OSError:
            pass
    return True, ""


def run_ephyra_slot(
    config: FuzzerConfig,
    *,
    target: str,
    suite_path: Path | None = None,
    worktree_dir: Path | None = None,
    target_sha: str = "",
    ref_label: str = "master",
    slot_duration_s: int | None = None,
    seed: int | None = None,
    crash_vault: CrashVault | None = None,
    webhook: DiscordWebhookNotifier | None = None,
    preempt_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> EngineSlotResult:
    """Execute one bounded Ephyra property-testing slot for a Tier 1/2 or custom suite."""
    safe_target = validate_target_name(target)
    started = time.monotonic()
    duration_budget_s = max(1, int(slot_duration_s or config.slot_duration_s))

    is_tier2 = safe_target in TIER2_SUITES
    is_builtin = safe_target in TIER1_SUITES or is_tier2

    if suite_path is not None:
        resolved_suite_dir = Path(suite_path)
    elif is_builtin:
        nested_suite = Path(config.ephyra_dir) / "case-studies" / "bitcoin" / "cluster-mempool"
        resolved_suite_dir = nested_suite if nested_suite.is_dir() else (Path(config.ephyra_dir) / "cluster-mempool")
    else:
        resolved_suite_dir = Path(config.harnesses_dir) / "custom" / safe_target

    if not resolved_suite_dir.is_dir():
        return EngineSlotResult(
            engine="ephyra",
            target=safe_target,
            ok=True,
            skipped_reason="missing_suite_dir",
        )

    build_preset = "build_ephyra_san" if is_tier2 else "build_ephyra_cov"
    build_dir = Path(config.data_dir) / build_preset
    if not build_dir.is_dir():
        fallback_preset = "build_ephyra_cov" if is_tier2 else "build_ephyra_san"
        fallback_dir = Path(config.data_dir) / fallback_preset
        if fallback_dir.is_dir():
            build_dir = fallback_dir
            build_preset = fallback_preset
        else:
            return EngineSlotResult(
                engine="ephyra",
                target=safe_target,
                ok=True,
                skipped_reason=f"missing_{build_preset}",
            )

    Path(config.tmp_dir).mkdir(parents=True, exist_ok=True)
    temp_home = Path(tempfile.mkdtemp(prefix=f"ephyra_home_{safe_target}_", dir=str(config.tmp_dir)))
    profraw_dir = temp_home / "profraw"
    profraw_dir.mkdir(parents=True, exist_ok=True)
    cargo_target_dir = Path(config.work_dir) / "ephyra_target"
    cargo_target_dir.mkdir(parents=True, exist_ok=True)

    run_seed = int(seed if seed is not None else (int(time.time()) & 0x7FFFFFFF))
    lib_paths = os.pathsep.join([str(build_dir / "lib"), str(build_dir / "src")])
    extra_env: dict[str, str] = {
        "CC": "clang-20",
        "CXX": "clang++-20",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "clang-20",
        "BITCOIN_BUILD_DIR": str(build_dir),
        "LIBRARY_PATH": lib_paths,
        "LD_LIBRARY_PATH": lib_paths,
        "CARGO_HOME": str(Path(config.ephyra_dir) / ".cargo"),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_JOBS": str(max(1, int(config.build_jobs))),
        "HOME": str(temp_home),
        "CARGO_TARGET_DIR": str(cargo_target_dir),
        "EPHYRA_BUDGET_MS": str(duration_budget_s * 1000),
        "EPHYRA_TESTS": str(config.ephyra_tests_per_slot),
        "EPHYRA_SEED": str(run_seed),
        "EPHYRA_FAILURES": str(config.ephyra_failures_cap),
        "LLVM_PROFILE_FILE": str(profraw_dir / f"{safe_target}_%p.profraw"),
    }
    if is_tier2:
        extra_env["CLUSTER_WORKER_MODE"] = "san"

    env = clean_fuzz_env(extra_env=extra_env)

    if is_builtin:
        _prepare_ephyra_bitcoin_links(config, worktree_dir)
        if is_tier2:
            workers_ok, workers_err = _ensure_ephyra_tier2_workers(
                config=config,
                suite_dir=resolved_suite_dir,
                target_sha=target_sha,
                env=env,
                preempt_event=preempt_event,
                stop_event=stop_event,
            )
            if not workers_ok:
                shutil.rmtree(temp_home, ignore_errors=True)
                return EngineSlotResult(
                    engine="ephyra",
                    target=safe_target,
                    ok=False,
                    duration_s=round(time.monotonic() - started, 3),
                    skipped_reason="tier2_workers_failed",
                    details={"error": workers_err},
                )

    cmd = ["cargo", "test", "--release", "--offline"]
    if (resolved_suite_dir / "tests" / f"{safe_target}.rs").is_file():
        cmd.extend(["--test", safe_target])
    elif is_builtin:
        cmd.append(safe_target)

    try:
        try:
            res = run_guarded_subprocess(
                cmd,
                cwd=resolved_suite_dir,
                env=env,
                timeout_s=float(duration_budget_s + 60),
                low_priority=True,
                max_ram_gb=float(config.max_ram_gb),
                min_host_free_ram_gb=float(config.min_host_free_ram_gb),
                preempt_event=preempt_event,
                stop_event=stop_event,
            )
        except OSError as exc:
            return EngineSlotResult(
                engine="ephyra",
                target=safe_target,
                ok=False,
                duration_s=round(time.monotonic() - started, 3),
                skipped_reason="cargo_unavailable",
                details={"error": str(exc)},
            )

        counterexamples = parse_ephyra_counterexamples(res.output)
        crashes_found = 0
        if (res.returncode != 0 or counterexamples) and not res.preempted:
            entries = counterexamples or [
                {
                    "trace_text": res.output[-8192:] if res.output else "ephyra failure",
                    "replay_text": f"EPHYRA_SEED={run_seed}",
                }
            ]
            for entry in entries:
                crashes_found += 1
                if crash_vault is not None:
                    repro_cmd = (
                        f"EPHYRA_SEED={run_seed} BITCOIN_BUILD_DIR={build_dir} "
                        f"{' '.join(cmd)}"
                    )
                    rec, is_new = crash_vault.record_crash(
                        engine="ephyra",
                        target=safe_target,
                        target_sha=target_sha,
                        ref_label=ref_label,
                        trace_text=entry["trace_text"],
                        repro_bytes=None,
                        ephyra_replay_text=entry["replay_text"],
                        deterministic=True,
                        build_flags=build_preset,
                        repro_cmd=repro_cmd,
                    )
                    if webhook is not None:
                        webhook.notify_crash(rec, is_new=is_new)

        coverage_pct: float | None = None
        if build_preset == "build_ephyra_cov" and not res.preempted:
            coverage_pct = _emit_ephyra_coverage(
                config=config,
                target=safe_target,
                suite_dir=resolved_suite_dir,
                build_dir=build_dir,
                env=env,
                profraw_dir=profraw_dir,
                preempt_event=preempt_event,
                stop_event=stop_event,
            )

        execs = _parse_ephyra_execs(res.output, int(config.ephyra_tests_per_slot))
        ok = (not res.preempted) and (not res.timed_out) and (not res.oom_killed) and (res.returncode == 0)
        return EngineSlotResult(
            engine="ephyra",
            target=safe_target,
            ok=ok,
            duration_s=round(time.monotonic() - started, 3),
            execs=execs,
            new_seeds=0,
            crashes_found=crashes_found,
            preempted=res.preempted,
            coverage_pct=coverage_pct,
            details={
                "build_preset": build_preset,
                "returncode": res.returncode,
                "timed_out": res.timed_out,
                "oom_killed": res.oom_killed,
                "seed": run_seed,
            },
        )
    finally:
        shutil.rmtree(temp_home, ignore_errors=True)
