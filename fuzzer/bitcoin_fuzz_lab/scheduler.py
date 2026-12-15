"""Continuous 24/7 fuzzing scheduler, git sync, override state machine, and cache management."""

from __future__ import annotations

import json
import logging
import os
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab import __version__
from bitcoin_fuzz_lab.audit_worker_watcher import AuditWorkerWatcher
from bitcoin_fuzz_lab.config import (
    ConfigError,
    FuzzerConfig,
    validate_branch_name,
    validate_sha,
)
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.engines import (
    EngineSlotResult,
    probe_honggfuzz_supported,
    probe_lsan_supported,
    run_afl_slot,
    run_ephyra_slot,
    run_honggfuzz_slot,
    run_libfuzzer_slot,
    run_replay_slot,
)
from bitcoin_fuzz_lab.git_builder import (
    BuildManager,
    GitRepoManager,
    GitSyncError,
    resolve_binary,
    run_git,
)
from bitcoin_fuzz_lab.llm_author.campaign import CampaignManager
from bitcoin_fuzz_lab.process_guard import redact_secrets
from bitcoin_fuzz_lab.target_planner import TargetPlanner
from bitcoin_fuzz_lab.telemetry import TelemetryRecorder, format_snapshot_inline
from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier

logger = logging.getLogger("bitcoin_fuzz_lab.scheduler")

SLOT_ORDER: tuple[str, ...] = ("ephyra", "afl", "honggfuzz", "libfuzzer")

CLEAR_CACHE_FLAGS: tuple[str, ...] = (
    "clear_ephyra_build",
    "clear_fuzz_nosan_build",
    "clear_fuzz_san_build",
    "clear_afl_build",
    "clear_hfuzz_build",
    "clear_valgrind_build",
    "clear_ccache",
    "clear_work",
    "clear_qa_assets",
    "clear_crashes",
    "clear_custom_harnesses",
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_iso(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class OverrideRequest:
    """Validated manual PR/branch/SHA fuzz override request."""

    ref_type: str
    ref: str
    duration_s: int = 3600
    requested_at: str = ""
    expires_at: str = ""
    commit_sha: str = ""
    ref_label: str = ""
    targets: tuple[str, ...] = ()

    @classmethod
    def create(
        cls,
        *,
        ref_type: str,
        ref: str,
        duration_s: int = 3600,
        commit_sha: str = "",
        targets: tuple[str, ...] = (),
    ) -> OverrideRequest:
        rtype = (ref_type or "").strip().lower()
        if rtype not in ("pr", "branch", "sha"):
            raise ValueError(f"ref_type must be 'pr', 'branch', or 'sha' (got {ref_type!r})")

        raw_ref = (ref or "").strip()
        if rtype == "pr":
            cleaned = raw_ref.lstrip("#")
            if not cleaned.isdigit() or int(cleaned) <= 0:
                raise ValueError(f"PR ref must be a positive integer (got {ref!r})")
            norm_ref = cleaned
            label = f"pr-{cleaned}"
        elif rtype == "branch":
            norm_ref = validate_branch_name(raw_ref)
            label = norm_ref
        else:
            norm_ref = validate_sha(raw_ref, "ref")
            label = norm_ref[:12]

        if isinstance(duration_s, bool) or not isinstance(duration_s, int):
            raise ValueError("duration_s must be an integer")
        clamped_dur = max(60, min(86400, duration_s))

        now = _utc_now()
        exp = now + timedelta(seconds=clamped_dur)
        return cls(
            ref_type=rtype,
            ref=norm_ref,
            duration_s=clamped_dur,
            requested_at=_utc_iso(now),
            expires_at=_utc_iso(exp),
            commit_sha=commit_sha,
            ref_label=label,
            targets=tuple(targets),
        )

    def to_dict(self, *, active: bool = True) -> dict[str, Any]:
        return {
            "active": active,
            "ref_label": self.ref_label,
            "ref_type": self.ref_type,
            "ref": self.ref,
            "commit_sha": self.commit_sha,
            "expires_at": self.expires_at,
            "targets": list(self.targets),
        }


def _empty_override_dict() -> dict[str, Any]:
    return {
        "active": False,
        "ref_label": "",
        "ref_type": "",
        "ref": "",
        "commit_sha": "",
        "expires_at": "",
        "targets": [],
    }


def _safe_remove_dir(path: Path) -> None:
    if path.is_symlink():
        path.unlink(missing_ok=True)
        return
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def _summarize_build_error(raw: str, *, max_chars: int = 240) -> str:
    """Extract a concise, redacted single-line tail from a CMake/compiler error."""
    cleaned = redact_secrets((raw or "").strip())
    if not cleaned:
        return "build failed"
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    if not lines:
        return "build failed"
    # Prefer the last few meaningful lines (often CMake Error / compiler error summary)
    tail = " | ".join(lines[-4:])
    if len(tail) > max_chars:
        tail = "..." + tail[-(max_chars - 3) :]
    return tail


def _bounded_build_error(raw: str, *, max_chars: int = 800) -> str:
    cleaned = redact_secrets((raw or "").strip())
    if not cleaned:
        return "build failed"
    if len(cleaned) > max_chars:
        return cleaned[-max_chars:]
    return cleaned


class FuzzLabScheduler:
    """Continuous multi-engine fuzzing scheduler with hourly sync, overrides, and preemption."""

    def __init__(
        self,
        config: FuzzerConfig,
        *,
        git_manager: GitRepoManager | None = None,
        build_manager: BuildManager | None = None,
        target_planner: TargetPlanner | None = None,
        crash_vault: CrashVault | None = None,
        webhook: DiscordWebhookNotifier | None = None,
        watcher: AuditWorkerWatcher | None = None,
        campaign_manager: CampaignManager | None = None,
        telemetry: TelemetryRecorder | None = None,
        pause_event: threading.Event | None = None,
        ephyra_runner: Callable[..., EngineSlotResult] = run_ephyra_slot,
        afl_runner: Callable[..., EngineSlotResult] = run_afl_slot,
        honggfuzz_runner: Callable[..., EngineSlotResult] = run_honggfuzz_slot,
        libfuzzer_runner: Callable[..., EngineSlotResult] = run_libfuzzer_slot,
        replay_runner: Callable[..., EngineSlotResult] = run_replay_slot,
        hfuzz_probe_fn: Callable[[], tuple[bool, str]] = probe_honggfuzz_supported,
        lsan_probe_fn: Callable[[Path, Path], bool] = probe_lsan_supported,
    ) -> None:
        self.config = config
        self.pause_event = pause_event or threading.Event()
        self.git_manager = git_manager or GitRepoManager(config)
        self.build_manager = build_manager or BuildManager(config)
        self.target_planner = target_planner or TargetPlanner(config)
        self.crash_vault = crash_vault or CrashVault(config.crashes_dir)
        self.webhook = webhook or DiscordWebhookNotifier(config)
        self.watcher = watcher or AuditWorkerWatcher(config, pause_event=self.pause_event)
        self.telemetry = telemetry or TelemetryRecorder(Path(config.data_dir) / "telemetry.jsonl")
        self.campaign_manager = campaign_manager or CampaignManager(
            config,
            self.crash_vault,
            pause_event=self.pause_event,
            webhook=self.webhook,
        )

        self._ephyra_runner = ephyra_runner
        self._afl_runner = afl_runner
        self._honggfuzz_runner = honggfuzz_runner
        self._libfuzzer_runner = libfuzzer_runner
        self._replay_runner = replay_runner
        self._hfuzz_probe_fn = hfuzz_probe_fn
        self._lsan_probe_fn = lsan_probe_fn

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._probes_done = False
        self._ready = False
        self._state = "starting"
        self._last_error = ""
        self._build_errors: dict[str, str] = {}
        self._last_sync_at = ""
        self._last_sync_monotonic = 0.0
        self._next_retry_monotonic = 0.0
        self._sync_needed: bool = True
        self._consecutive_skipped_slots = 0
        self._target_sha = ""
        self._tree_hash = ""
        self._ref_label = config.target_branch
        self._current_worktree: Path | None = None
        self._build_skipped_unchanged = False
        self._lsan_supported: bool | None = None
        self._last_daily_campaign_date = ""

        self._slot_index = 0
        self._slots_since_replay = 0
        self._last_slot: dict[str, Any] = {}
        self._engines: dict[str, dict[str, Any]] = {
            "ephyra": {
                "enabled": bool(config.ephyra_enabled),
                "status": "ready" if config.ephyra_enabled else "disabled",
                "slots_run": 0,
                "execs": 0,
                "crashes_found": 0,
                "last_target": "",
                "last_run_at": "",
                "last_coverage_pct": None,
            },
            "afl": {
                "enabled": bool(config.afl_enabled),
                "status": "ready" if config.afl_enabled else "disabled",
                "slots_run": 0,
                "execs": 0,
                "new_seeds": 0,
                "crashes_found": 0,
                "last_target": "",
                "last_run_at": "",
            },
            "honggfuzz": {
                "enabled": bool(config.honggfuzz_enabled),
                "status": "probing" if config.honggfuzz_enabled else "disabled",
                "slots_run": 0,
                "execs": 0,
                "new_seeds": 0,
                "crashes_found": 0,
                "last_target": "",
                "last_run_at": "",
            },
            "libfuzzer": {
                "enabled": bool(config.libfuzzer_enabled),
                "status": "ready" if config.libfuzzer_enabled else "disabled",
                "slots_run": 0,
                "execs": 0,
                "new_seeds": 0,
                "crashes_found": 0,
                "last_target": "",
                "last_run_at": "",
            },
            "replay": {
                "enabled": True,
                "status": "ready",
                "slots_run": 0,
                "execs": 0,
                "new_seeds": 0,
                "crashes_found": 0,
                "last_target": "",
                "last_run_at": "",
            },
        }

        self._override_state_path = Path(config.work_dir) / "override_state.json"
        self._override: OverrideRequest | None = self._load_override_state()

    def _load_override_state(self) -> OverrideRequest | None:
        if not self._override_state_path.is_file():
            return None
        try:
            raw = json.loads(self._override_state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(raw, dict) or not raw.get("active"):
            return None
        exp = _parse_utc_iso(str(raw.get("expires_at") or ""))
        if exp is None or _utc_now() >= exp:
            return None
        try:
            return OverrideRequest(
                ref_type=str(raw["ref_type"]),
                ref=str(raw["ref"]),
                duration_s=int(raw.get("duration_s") or 3600),
                requested_at=str(raw.get("requested_at") or ""),
                expires_at=str(raw["expires_at"]),
                commit_sha=str(raw.get("commit_sha") or ""),
                ref_label=str(raw.get("ref_label") or ""),
                targets=tuple(str(t) for t in (raw.get("targets") or ())),
            )
        except (KeyError, TypeError, ValueError):
            return None

    def _persist_override_state(self, req: OverrideRequest | None) -> None:
        try:
            self._override_state_path.parent.mkdir(parents=True, exist_ok=True)
            payload = req.to_dict(active=True) if req is not None else _empty_override_dict()
            if req is not None:
                payload["duration_s"] = req.duration_s
                payload["requested_at"] = req.requested_at
            tmp = self._override_state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self._override_state_path)
        except OSError as exc:
            logger.warning("Failed to persist override state: %s", exc)

    def run_startup_probes(self) -> None:
        """Probe Honggfuzz seccomp compatibility, LSan support, and sync qa-assets."""
        with self._lock:
            if self.config.honggfuzz_enabled:
                supported, reason = self._hfuzz_probe_fn()
                self._engines["honggfuzz"]["status"] = "ready" if supported else reason
            else:
                self._engines["honggfuzz"]["status"] = "disabled"

            san_bin = resolve_binary(Path(self.config.data_dir) / "build_fuzz_san" / "bin" / "fuzz")
            if san_bin.is_file():
                wt = self._current_worktree or Path(self.config.worktrees_dir) / "master"
                self._lsan_supported = bool(self._lsan_probe_fn(san_bin, wt))

            self._probes_done = True

        if self.config.qa_assets_url.strip():
            try:
                self.git_manager.sync_qa_assets()
            except Exception as exc:
                logger.warning("qa-assets sync warning: %s", redact_secrets(str(exc)))

    def check_override_expiry(self) -> bool:
        """Auto-revert active override to master when expires_at has passed."""
        with self._lock:
            if self._override is None:
                return False
            exp = _parse_utc_iso(self._override.expires_at)
            if exp is not None and _utc_now() < exp:
                return False
            logger.info(
                "Override %s expired at %s; auto-reverting to %s",
                self._override.ref_label,
                self._override.expires_at,
                self.config.target_branch,
            )
            self._override = None
            self._ref_label = self.config.target_branch
            self._persist_override_state(None)
            self._last_sync_monotonic = 0.0
            self._next_retry_monotonic = 0.0
            self._sync_needed = True
            return True

    def start_override(
        self,
        *,
        ref_type: str,
        ref: str,
        duration_s: int = 3600,
    ) -> dict[str, Any]:
        """Activate a temporary PR/branch/SHA override with bounded expiry."""
        req = OverrideRequest.create(
            ref_type=ref_type,
            ref=ref,
            duration_s=duration_s,
        )
        resolved_sha = req.ref if req.ref_type == "sha" else ""
        matched_targets: tuple[str, ...] = ()

        if self.config.target_repo_url.strip() and (self.git_manager.clone_dir / ".git").exists():
            try:
                resolved_sha = self.git_manager.resolve_ref(ref_type=req.ref_type, ref=req.ref)
                wt = self.git_manager.prepare_worktree("override", resolved_sha)
                diff_proc = run_git(
                    ["diff", "--name-only", f"origin/{self.config.target_branch}...HEAD", "--", "src/"],
                    cwd=wt,
                    timeout_s=30.0,
                    check=False,
                )
                changed = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]
                if not changed:
                    show_proc = run_git(
                        ["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD", "--", "src/"],
                        cwd=wt,
                        timeout_s=30.0,
                        check=False,
                    )
                    changed = [ln.strip() for ln in show_proc.stdout.splitlines() if ln.strip()]
                self.target_planner.refresh(wt)
                matched = self.target_planner.targets_for_changed_files(changed)
                matched_targets = tuple(matched)
            except Exception as exc:
                logger.warning("Deferred override git resolution: %s", redact_secrets(str(exc)))

        updated = OverrideRequest(
            ref_type=req.ref_type,
            ref=req.ref,
            duration_s=req.duration_s,
            requested_at=req.requested_at,
            expires_at=req.expires_at,
            commit_sha=resolved_sha,
            ref_label=req.ref_label,
            targets=matched_targets,
        )
        with self._lock:
            self._override = updated
            self._ref_label = updated.ref_label
            if resolved_sha:
                self._target_sha = resolved_sha
            self._last_sync_monotonic = 0.0
            self._next_retry_monotonic = 0.0
            self._sync_needed = True
            self._persist_override_state(updated)
            return updated.to_dict(active=True)

    def cancel_override(self) -> dict[str, Any]:
        """Cancel any active override and revert scheduling to target_branch."""
        with self._lock:
            self._override = None
            self._ref_label = self.config.target_branch
            self._last_sync_monotonic = 0.0
            self._next_retry_monotonic = 0.0
            self._sync_needed = True
            self._persist_override_state(None)
            return _empty_override_dict()

    def current_override_dict(self) -> dict[str, Any]:
        self.check_override_expiry()
        with self._lock:
            if self._override is None:
                return _empty_override_dict()
            return self._override.to_dict(active=True)

    def sync_and_build(self, *, force: bool = False) -> bool:
        """Sync git repo, check C++ tree hash, refresh targets, and build only if C++ changed."""
        if not self.config.target_repo_url.strip():
            with self._lock:
                self._state = "unconfigured"
                self._ready = True
            return False

        self.check_override_expiry()
        with self._lock:
            active_ov = self._override

        if active_ov is not None:
            ref_type = active_ov.ref_type
            ref_val = active_ov.ref
            wt_name = "override"
            ref_label = active_ov.ref_label
        else:
            ref_type = "branch"
            ref_val = self.config.target_branch
            wt_name = "master"
            ref_label = self.config.target_branch

        try:
            sha = self.git_manager.sync_repos(ref_type=ref_type, ref=ref_val)
            wt_path = self.git_manager.prepare_worktree(wt_name, sha)
            tree_hash = self.git_manager.compute_cpp_tree_hash(wt_path)
        except (GitSyncError, ConfigError, ValueError, OSError) as exc:
            err = redact_secrets(str(exc))
            logger.warning("Git sync failed: %s", err)
            retry_delay = min(600.0, max(30.0, float(self.config.poll_interval_s)))
            now_mono = time.monotonic()
            with self._lock:
                self._last_error = err
                self._state = "error"
                self._sync_needed = False
                self._last_sync_monotonic = now_mono
                self._next_retry_monotonic = now_mono + retry_delay
            return False

        nosan_bin = resolve_binary(Path(self.config.data_dir) / "build_fuzz_nosan" / "bin" / "fuzz")
        self.target_planner.refresh(
            wt_path,
            fuzz_bin=nosan_bin if nosan_bin.is_file() else None,
        )

        # Update override commit SHA and diff-mapped targets if override active
        if active_ov is not None:
            diff_proc = run_git(
                ["diff", "--name-only", f"origin/{self.config.target_branch}...HEAD", "--", "src/"],
                cwd=wt_path,
                timeout_s=30.0,
                check=False,
            )
            changed = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]
            if not changed:
                show_proc = run_git(
                    ["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD", "--", "src/"],
                    cwd=wt_path,
                    timeout_s=30.0,
                    check=False,
                )
                changed = [ln.strip() for ln in show_proc.stdout.splitlines() if ln.strip()]
            mapped = tuple(self.target_planner.targets_for_changed_files(changed))
            with self._lock:
                if self._override is not None and self._override.ref_label == active_ov.ref_label:
                    self._override = OverrideRequest(
                        ref_type=active_ov.ref_type,
                        ref=active_ov.ref,
                        duration_s=active_ov.duration_s,
                        requested_at=active_ov.requested_at,
                        expires_at=active_ov.expires_at,
                        commit_sha=sha,
                        ref_label=active_ov.ref_label,
                        targets=mapped,
                    )
                    self._persist_override_state(self._override)

        with self._lock:
            same_tree = bool(self._tree_hash and tree_hash == self._tree_hash)
            self._target_sha = sha
            self._ref_label = ref_label
            self._current_worktree = wt_path
            self._last_sync_at = _utc_iso()
            self._last_sync_monotonic = time.monotonic()

        if same_tree and not force:
            with self._lock:
                self._build_skipped_unchanged = True
                self._sync_needed = False
                self._next_retry_monotonic = 0.0
                self._build_errors = {}
                self._ready = True
                self._state = "running"
                self._last_error = ""
            return True

        with self._lock:
            self._build_skipped_unchanged = False
            self._state = "building"

        self.telemetry.start_activity("build_all", target=sha[:12])
        try:
            try:
                build_results = self.build_manager.build_all(
                    wt_path,
                    tree_hash=tree_hash,
                    commit_sha=sha,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                    telemetry=self.telemetry,
                )
            except TypeError:
                build_results = self.build_manager.build_all(
                    wt_path,
                    tree_hash=tree_hash,
                    commit_sha=sha,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
        finally:
            self.telemetry.stop_activity(phase="build_all", target=sha[:12], event="end")
        san_bin = resolve_binary(Path(self.config.data_dir) / "build_fuzz_san" / "bin" / "fuzz")
        if san_bin.is_file():
            self._lsan_supported = bool(self._lsan_probe_fn(san_bin, wt_path))
        nosan_bin_after = resolve_binary(Path(self.config.data_dir) / "build_fuzz_nosan" / "bin" / "fuzz")
        if nosan_bin_after.is_file() and not nosan_bin.is_file():
            self.target_planner.refresh(wt_path, fuzz_bin=nosan_bin_after)

        preempted = any(r.preempted for r in build_results.values())
        failed = [name for name, r in build_results.items() if not r.ok and not r.preempted]
        build_clean = (
            bool(build_results)
            and not preempted
            and not failed
            and not self.pause_event.is_set()
            and not self._stop_event.is_set()
        )
        failed_errors: dict[str, str] = {}
        for name in failed:
            bounded = _bounded_build_error(build_results[name].error)
            failed_errors[name] = bounded
            logger.warning("Build preset %s failed: %s", name, _summarize_build_error(bounded, max_chars=400))

        now_mono = time.monotonic()
        retry_delay = min(600.0, max(30.0, float(self.config.poll_interval_s)))
        with self._lock:
            if build_clean:
                self._tree_hash = tree_hash
                self._sync_needed = False
                self._next_retry_monotonic = 0.0
                self._build_errors = {}
            self._ready = True
            if preempted or self.pause_event.is_set():
                self._state = "paused"
            elif failed:
                self._state = "degraded"
                self._sync_needed = False
                self._next_retry_monotonic = now_mono + retry_delay
                self._build_errors = failed_errors
                first_name = failed[0]
                first_snippet = _summarize_build_error(failed_errors[first_name])
                self._last_error = f"Build failures: {', '.join(failed)} ({first_name}: {first_snippet})"
            elif not build_results:
                self._state = "running"
            else:
                self._state = "running"
                self._last_error = ""
        return build_clean

    def _eligible_engines(self) -> list[str]:
        out: list[str] = []
        for eng in SLOT_ORDER:
            meta = self._engines[eng]
            if not meta["enabled"]:
                continue
            if eng == "honggfuzz" and str(meta.get("status", "")).startswith("unavailable"):
                continue
            out.append(eng)
        return out

    def _choose_next_engine(self) -> str | None:
        eligible = self._eligible_engines()
        if not eligible:
            return None
        if self._slots_since_replay >= self.config.replay_interval_slots:
            if self.target_planner.all_targets(kind="libfuzzer"):
                return "replay"
        for offset in range(len(SLOT_ORDER)):
            cand = SLOT_ORDER[(self._slot_index + offset) % len(SLOT_ORDER)]
            if cand in eligible:
                self._slot_index = (SLOT_ORDER.index(cand) + 1) % len(SLOT_ORDER)
                return cand
        return None

    def run_next_slot(self) -> EngineSlotResult | None:
        """Execute one scheduled engine slot unless paused for audit-worker."""
        if self.pause_event.is_set() or self._stop_event.is_set():
            with self._lock:
                if self.pause_event.is_set():
                    self._state = "paused"
            return None

        self.check_override_expiry()
        with self._lock:
            wt = self._current_worktree
            target_sha = self._target_sha
            ref_label = self._ref_label
            override_targets = (
                list(self._override.targets)
                if (self._override is not None and self._override.targets)
                else None
            )

        if wt is None:
            return None

        engine = self._choose_next_engine()
        if engine is None:
            return None

        kind = "ephyra" if engine == "ephyra" else "libfuzzer"
        target_desc = self.target_planner.select_next(
            kind=kind,
            override_targets=override_targets,
        )
        if target_desc is None and override_targets is not None:
            # Fallback to unfiltered selection if override diff didn't match this engine's kind
            target_desc = self.target_planner.select_next(kind=kind)
        if target_desc is None:
            if engine == "replay":
                self._slots_since_replay = 0
            return None

        with self._lock:
            self._state = f"fuzzing:{engine}"

        self.telemetry.start_activity(f"slot:{engine}", target=target_desc.name)
        result: EngineSlotResult
        try:
            if engine == "ephyra":
                result = self._ephyra_runner(
                    self.config,
                    target=target_desc.name,
                    suite_path=Path(target_desc.suite_path) if target_desc.suite_path else None,
                    worktree_dir=wt,
                    target_sha=target_sha,
                    ref_label=ref_label,
                    crash_vault=self.crash_vault,
                    webhook=self.webhook,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
                self._slots_since_replay += 1
            elif engine == "afl":
                result = self._afl_runner(
                    self.config,
                    target=target_desc.name,
                    worktree_dir=wt,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
                self._slots_since_replay += 1
            elif engine == "honggfuzz":
                result = self._honggfuzz_runner(
                    self.config,
                    target=target_desc.name,
                    worktree_dir=wt,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
                self._slots_since_replay += 1
            elif engine == "libfuzzer":
                result = self._libfuzzer_runner(
                    self.config,
                    target=target_desc.name,
                    worktree_dir=wt,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
                self._slots_since_replay += 1
            else:
                result = self._replay_runner(
                    self.config,
                    target=target_desc.name,
                    worktree_dir=wt,
                    target_sha=target_sha,
                    ref_label=ref_label,
                    crash_vault=self.crash_vault,
                    webhook=self.webhook,
                    preempt_event=self.pause_event,
                    stop_event=self._stop_event,
                )
                self._slots_since_replay = 0
        finally:
            slot_end_snap = self.telemetry.stop_activity(
                phase=f"slot:{engine}",
                target=target_desc.name,
                event="end",
            )

        if not result.skipped_reason:
            tel_str = format_snapshot_inline(slot_end_snap)
            slot_st = "PREEMPTED" if result.preempted else ("OK" if result.ok else "FAIL")
            logger.info(
                "Slot %s:%s -> %s (%.1fs, execs=%d, new_seeds=%d, crashes=%d%s)",
                engine,
                result.target,
                slot_st,
                float(result.duration_s),
                int(result.execs),
                int(result.new_seeds),
                int(result.crashes_found),
                f", {tel_str}" if tel_str else "",
            )

        with self._lock:
            eng_stats = self._engines[engine]
            eng_stats["slots_run"] = int(eng_stats["slots_run"]) + 1
            eng_stats["execs"] = int(eng_stats["execs"]) + max(0, int(result.execs))
            eng_stats["crashes_found"] = int(eng_stats["crashes_found"]) + max(0, int(result.crashes_found))
            if "new_seeds" in eng_stats:
                eng_stats["new_seeds"] = int(eng_stats["new_seeds"]) + max(0, int(result.new_seeds))
            if engine == "ephyra" and result.coverage_pct is not None:
                eng_stats["last_coverage_pct"] = result.coverage_pct
            eng_stats["last_target"] = result.target
            eng_stats["last_run_at"] = _utc_iso()
            if result.skipped_reason and engine == "honggfuzz" and "seccomp" in result.skipped_reason:
                eng_stats["status"] = result.skipped_reason
            elif result.preempted:
                eng_stats["status"] = "preempted"
            elif result.skipped_reason:
                eng_stats["status"] = f"skipped:{result.skipped_reason}"
            else:
                eng_stats["status"] = "ready" if result.ok else "error"

            if result.skipped_reason:
                self._consecutive_skipped_slots += 1
            elif not result.preempted:
                self._consecutive_skipped_slots = 0

            self._last_slot = {
                "engine": result.engine,
                "target": result.target,
                "ok": result.ok,
                "duration_s": result.duration_s,
                "execs": result.execs,
                "new_seeds": result.new_seeds,
                "crashes_found": result.crashes_found,
                "preempted": result.preempted,
                "skipped_reason": result.skipped_reason,
                "finished_at": _utc_iso(),
            }
            self._state = "paused" if self.pause_event.is_set() else ("degraded" if self._build_errors else "running")
        return result

    def _maybe_run_daily_campaign(self) -> None:
        if not (self.config.llm_enabled and self.config.llm_daily_schedule_enabled):
            return
        if self.pause_event.is_set() or self.campaign_manager.is_active():
            return
        now = _utc_now()
        today = now.strftime("%Y-%m-%d")
        if now.hour < self.config.llm_daily_hour_utc or self._last_daily_campaign_date == today:
            return
        self._last_daily_campaign_date = today
        with self._lock:
            wt = self._current_worktree
            sha = self._target_sha
            ref_label = self._ref_label
        self.campaign_manager.run_campaign(
            worktree_dir=wt,
            target_sha=sha,
            ref_label=ref_label,
            preempt_event=self.pause_event,
            stop_event=self._stop_event,
        )

    def run_once(self) -> None:
        """Execute one full scheduler tick (probes -> sync/build if due -> slot -> optional daily LLM)."""
        if not self._probes_done:
            self.run_startup_probes()

        if self.pause_event.is_set():
            with self._lock:
                self._state = "paused"
            return

        self.check_override_expiry()
        now_mono = time.monotonic()
        retry_due = bool(self._next_retry_monotonic and now_mono >= self._next_retry_monotonic)
        in_backoff = bool(self._next_retry_monotonic and now_mono < self._next_retry_monotonic)
        due_sync = (
            self._sync_needed
            or retry_due
            or (self._current_worktree is None and not in_backoff)
            or (now_mono - self._last_sync_monotonic) >= float(self.config.poll_interval_s)
        )
        if due_sync and self.config.target_repo_url.strip():
            self.sync_and_build()
        elif not self.config.target_repo_url.strip():
            with self._lock:
                self._ready = True
                self._state = "unconfigured"
            return

        if not self.pause_event.is_set() and not self._stop_event.is_set():
            slot_res = self.run_next_slot()
            if slot_res is None:
                with self._lock:
                    self._consecutive_skipped_slots += 1

        if not self._stop_event.is_set():
            self._maybe_run_daily_campaign()

    def _loop_sleep_seconds(self) -> float:
        with self._lock:
            skips = self._consecutive_skipped_slots
        if skips <= 0:
            return 0.5
        return min(30.0, 5.0 * float(skips))

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.watcher.poll_once()
            except Exception as exc:
                logger.debug("Watcher poll warning: %s", exc)

            if self.pause_event.is_set():
                with self._lock:
                    self._state = "paused"
                self._stop_event.wait(timeout=min(2.0, float(self.config.audit_worker_poll_s)))
                continue

            try:
                self.run_once()
            except Exception as exc:
                err = redact_secrets(str(exc))
                logger.exception("Scheduler loop error: %s", err)
                with self._lock:
                    self._last_error = err
                    self._state = "error"
                self._stop_event.wait(timeout=5.0)

            self._stop_event.wait(timeout=self._loop_sleep_seconds())

    def start(self) -> None:
        """Start AuditWorkerWatcher and background fuzzing scheduler loop."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self.watcher.start()
            self._thread = threading.Thread(
                target=self._loop,
                name="fuzz-lab-scheduler",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_s: float = 10.0) -> None:
        """Signal cooperative shutdown and wait for scheduler and watcher threads."""
        self._stop_event.set()
        self.telemetry.shutdown()
        self.watcher.stop(timeout_s=min(5.0, timeout_s))
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.2, float(timeout_s)))
        with self._lock:
            if self._thread is thread:
                self._thread = None

    def clear_cache(self, **flags: bool) -> dict[str, Any]:
        """Selectively clear build/work/cache directories while preserving crashes & custom harnesses."""
        unknown = set(flags.keys()) - set(CLEAR_CACHE_FLAGS)
        if unknown:
            raise ValueError(f"Unknown clear_cache flags: {sorted(unknown)}")

        data_dir = Path(self.config.data_dir)
        targets: list[tuple[str, list[Path]]] = [
            (
                "clear_ephyra_build",
                [data_dir / "build_ephyra_cov", data_dir / "build_ephyra_san"],
            ),
            ("clear_fuzz_nosan_build", [data_dir / "build_fuzz_nosan"]),
            ("clear_fuzz_san_build", [data_dir / "build_fuzz_san"]),
            (
                "clear_afl_build",
                [data_dir / "build_afl", data_dir / "build_afl_cmplog"],
            ),
            ("clear_hfuzz_build", [data_dir / "build_hfuzz"]),
            ("clear_valgrind_build", [data_dir / "build_valgrind"]),
            ("clear_ccache", [Path(self.config.ccache_dir)]),
            ("clear_work", [Path(self.config.work_dir), Path(self.config.tmp_dir)]),
            ("clear_qa_assets", [Path(self.config.qa_assets_dir)]),
            ("clear_crashes", [Path(self.config.crashes_dir)]),
            ("clear_custom_harnesses", [Path(self.config.harnesses_dir) / "custom"]),
        ]

        cleared: list[str] = []
        preserved: list[str] = []

        with self._lock:
            for flag_name, dirs in targets:
                requested = bool(flags.get(flag_name, False))
                if requested:
                    for d in dirs:
                        _safe_remove_dir(d)
                    if flag_name in ("clear_work", "clear_ccache", "clear_crashes", "clear_custom_harnesses"):
                        for d in dirs:
                            d.mkdir(parents=True, exist_ok=True)
                    cleared.append(flag_name)
                    if flag_name.endswith("_build"):
                        self._tree_hash = ""
                        self._sync_needed = True
                        self._next_retry_monotonic = 0.0
                else:
                    preserved.append(flag_name)

        return {
            "status": "cleared",
            "cleared": cleared,
            "preserved": preserved,
        }

    def coverage_summary(self) -> dict[str, Any]:
        cov_dir = Path(self.config.coverage_dir)
        files: list[str] = []
        if cov_dir.is_dir():
            for entry in sorted(cov_dir.iterdir(), key=lambda p: p.name):
                if entry.is_symlink():
                    continue
                if entry.is_file() or (entry.is_dir() and (entry / "index.html").is_file()):
                    files.append(entry.name)
        return {
            "coverage_dir": str(cov_dir),
            "reports": files,
            "index_url": "/coverage/" if files else "",
        }

    def status(self) -> dict[str, Any]:
        """Return full non-secret status dictionary for HTTP API and dashboard."""
        self.check_override_expiry()
        watcher_status = self.watcher.status()
        paused = self.pause_event.is_set()
        crashes_count = len(self.crash_vault.list_crashes())
        tier_stats = self.target_planner.stats()
        campaign_status = self.campaign_manager.status()
        cov_summary = self.coverage_summary()
        telemetry_status = self.telemetry.status_payload()

        with self._lock:
            engines_copy = {k: dict(v) for k, v in self._engines.items()}
            ov_dict = self._override.to_dict(active=True) if self._override else _empty_override_dict()
            return {
                "status": "paused" if paused else self._state,
                "ready": bool(self._ready or self._probes_done),
                "version": __version__,
                "paused_for_audit_worker": paused,
                "pause_reason": watcher_status.reason if paused else "",
                "telemetry": telemetry_status,
                "audit_worker": {
                    "configured": watcher_status.configured,
                    "reachable": watcher_status.reachable,
                    "busy": watcher_status.busy,
                    "reason": watcher_status.reason,
                    "active_job_id": watcher_status.active_job_id,
                    "queued_jobs": watcher_status.queued_jobs,
                    "dynamic_state": watcher_status.dynamic_state,
                    "last_checked_at": watcher_status.last_checked_at,
                    "last_error": watcher_status.last_error,
                },
                "target_repo_configured": bool(self.config.target_repo_url.strip()),
                "target_branch": self.config.target_branch,
                "target_sha": self._target_sha,
                "ref_label": self._ref_label,
                "tree_hash": self._tree_hash,
                "build_skipped_unchanged": self._build_skipped_unchanged,
                "lsan_supported": self._lsan_supported,
                "last_sync_at": self._last_sync_at,
                "last_error": self._last_error,
                "build_errors": dict(self._build_errors),
                "override": ov_dict,
                "engines": engines_copy,
                "last_slot": dict(self._last_slot),
                "tier_stats": tier_stats,
                "campaign": campaign_status,
                "llm_enabled": bool(self.config.llm_enabled),
                "crashes_count": crashes_count,
                "coverage": cov_summary,
            }


__all__ = [
    "CLEAR_CACHE_FLAGS",
    "FuzzLabScheduler",
    "OverrideRequest",
    "SLOT_ORDER",
]
