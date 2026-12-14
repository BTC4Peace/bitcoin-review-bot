"""Part 2 bounded LLM Ephyra harness hill-climbing campaign manager."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.llm_author.providers import (
    AuthorTurnResult,
    BaseAuthorBackend,
    CreditCheckResult,
    create_author_backend,
)
from bitcoin_fuzz_lab.process_guard import (
    SubprocessResult,
    clean_fuzz_env,
    redact_secrets,
    run_guarded_subprocess,
)
from bitcoin_fuzz_lab.webhook import DiscordWebhookNotifier

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_REPLAY_RE = re.compile(r"EPHYRA_REPLAY=([A-Za-z0-9_.:-]+)")
_FAILURE_LINE_RE = re.compile(
    r"(?:panicked at|invariant|assertion failed|FAILED|EPHYRA_REPLAY=)",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink() or os.path.islink(path):
        return True
    if os.name == "nt" and path.exists():
        try:
            st = path.lstat()
            attrs = getattr(st, "st_file_attributes", 0)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if attrs & reparse_flag:
                return True
        except OSError:
            return True
    return False


def _assert_no_symlinks_under(base: Path, target: Path) -> None:
    """Verify neither base nor any existing component between base and target is a symlink."""
    if base.exists() and _is_reparse_or_symlink(base):
        raise ValueError(f"Symlink/reparse point not permitted at staging base: {base}")
    try:
        rel = target.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Path {target} escapes staging root {base}") from exc

    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.exists() and _is_reparse_or_symlink(cur):
            raise ValueError(f"Symlink/reparse point not permitted in staging path: {cur}")


class StagedWorkspace:
    """Strictly confined staging workspace under `/data/harnesses/staging/<subsystem>/`."""

    CHECKPOINT_FILE = ".campaign_checkpoint.json"

    def __init__(self, staging_root: Path | str, subsystem: str) -> None:
        self.subsystem = validate_target_name(subsystem)
        self.staging_root = Path(staging_root)
        self.root = self.staging_root / self.subsystem

    def ensure_initialized(self) -> Path:
        self.staging_root.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(self.staging_root):
            raise ValueError(f"Staging root must not be a symlink: {self.staging_root}")
        self.root.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(self.root):
            raise ValueError(f"Staging workspace must not be a symlink: {self.root}")
        (self.root / "src").mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(self.root / "src"):
            raise ValueError("Staging src directory must not be a symlink")
        return self.root

    def resolve_staging_path(self, rel_path: str | Path) -> Path:
        raw = str(rel_path).strip()
        if not raw:
            raise ValueError("Staging relative path must not be empty.")
        if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
            raise ValueError("Staging path contains NUL or control characters.")
        if "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
            raise ValueError(f"Staging path must be relative POSIX path: {raw!r}")

        parts = [p for p in raw.split("/") if p != ""]
        if not parts or raw.endswith("/"):
            raise ValueError(f"Invalid staging file path: {raw!r}")

        for part in parts:
            if part in (".", "..", ".git"):
                raise ValueError(f"Forbidden path segment {part!r} in staging path: {raw!r}")
            stem = part.split(".", 1)[0].upper()
            if stem in _WINDOWS_RESERVED_NAMES:
                raise ValueError(f"Windows reserved filename {part!r} rejected: {raw!r}")

        candidate = self.root.joinpath(*parts)
        if self.staging_root.exists() and _is_reparse_or_symlink(self.staging_root):
            raise ValueError(f"Staging root must not be a symlink: {self.staging_root}")
        if self.root.exists():
            _assert_no_symlinks_under(self.root, candidate)

        resolved_root = self.root.resolve()
        resolved_candidate = candidate.resolve()
        if resolved_candidate == resolved_root or not resolved_candidate.is_relative_to(resolved_root):
            raise ValueError(f"Resolved path {resolved_candidate} escapes staging root {resolved_root}")
        return candidate

    def write_file(self, rel_path: str | Path, content: str) -> Path:
        self.ensure_initialized()
        dest = self.resolve_staging_path(rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        _assert_no_symlinks_under(self.root, dest)
        tmp_path = dest.with_name(f".tmp_{dest.name}_{os.getpid()}")
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, dest)
        return dest

    def read_file(self, rel_path: str | Path) -> str:
        target = self.resolve_staging_path(rel_path)
        return target.read_text(encoding="utf-8")

    def list_files(self) -> list[str]:
        if not self.root.is_dir():
            return []
        out: list[str] = []
        for path in sorted(self.root.rglob("*")):
            if _is_reparse_or_symlink(path):
                continue
            if not path.is_file():
                continue
            rel = path.relative_to(self.root).as_posix()
            if rel.startswith("target/") or rel == self.CHECKPOINT_FILE:
                continue
            out.append(rel)
        return out

    def save_checkpoint(self, state: Mapping[str, Any]) -> Path:
        self.ensure_initialized()
        cp_path = self.resolve_staging_path(self.CHECKPOINT_FILE)
        tmp = cp_path.with_name(f".tmp_cp_{os.getpid()}.json")
        tmp.write_text(json.dumps(dict(state), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, cp_path)
        return cp_path

    def load_checkpoint(self) -> dict[str, Any] | None:
        cp_path = self.root / self.CHECKPOINT_FILE
        if not cp_path.is_file() or _is_reparse_or_symlink(cp_path):
            return None
        try:
            loaded = json.loads(cp_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def clear_checkpoint(self) -> None:
        cp_path = self.root / self.CHECKPOINT_FILE
        if cp_path.exists() and not _is_reparse_or_symlink(cp_path):
            try:
                cp_path.unlink()
            except OSError:
                pass


@dataclass(slots=True)
class CampaignRoundResult:
    """Metrics and verification gate status for one hill-climbing round."""

    round_index: int
    ok: bool
    build_cov_ok: bool = False
    build_san_ok: bool = False
    tests_ok: bool = False
    ephyra_check_ok: bool = False
    shrinker_ok: bool = False
    coverage_pct: float = 0.0
    coverage_delta_pct: float = 0.0
    new_failures: int = 0
    invariants_count: int = 0
    spent_usd: float = 0.0
    preempted: bool = False
    error: str = ""
    details: str = ""


@dataclass(slots=True)
class CampaignResult:
    """Terminal result of a Part 2 LLM authoring campaign."""

    campaign_id: str
    subsystem: str
    backend: str
    status: str
    promoted: bool
    rounds_run: int
    total_spent_usd: float
    best_coverage_pct: float
    crashes_recorded: int
    stop_reason: str
    rounds: list[CampaignRoundResult] = field(default_factory=list)
    staging_dir: str = ""
    custom_dir: str = ""


def _read_bounded_text(path: Path, limit: int = 8000) -> str:
    try:
        if not path.is_file() or _is_reparse_or_symlink(path):
            return ""
        text = path.read_text(encoding="utf-8", errors="replace")
        return text[:limit]
    except OSError:
        return ""


def _collect_cpp_header_context(worktree_dir: Path | None, subsystem: str, limit_chars: int = 8000) -> str:
    if worktree_dir is None:
        return ""
    src_dir = worktree_dir / "src"
    if not src_dir.is_dir():
        return ""
    tokens = [tok for tok in re.split(r"[^a-zA-Z0-9]+", subsystem.lower()) if len(tok) >= 3]
    chunks: list[str] = []
    total = 0
    for header in sorted(src_dir.rglob("*.h")):
        if _is_reparse_or_symlink(header):
            continue
        rel = header.relative_to(worktree_dir).as_posix()
        low = rel.lower()
        if tokens and not any(tok in low for tok in tokens):
            continue
        snippet = _read_bounded_text(header, limit=2500)
        if not snippet:
            continue
        block = f"--- {rel} ---\n{snippet}\n"
        if total + len(block) > limit_chars:
            break
        chunks.append(block)
        total += len(block)
    return "\n".join(chunks)


def _extract_shrunk_failures(output_text: str) -> list[tuple[str, str]]:
    """Return list of `(replay_token, trace_excerpt)` from Ephyra/Cargo test output."""
    if not output_text:
        return []
    lines = output_text.splitlines()
    failures: list[tuple[str, str]] = []
    seen_replays: set[str] = set()

    for idx, line in enumerate(lines):
        m = _REPLAY_RE.search(line)
        if m:
            replay_tok = m.group(1).strip()
            if replay_tok not in seen_replays:
                seen_replays.add(replay_tok)
                lo = max(0, idx - 5)
                hi = min(len(lines), idx + 6)
                failures.append((replay_tok, "\n".join(lines[lo:hi])))

    if not failures:
        for idx, line in enumerate(lines):
            if _FAILURE_LINE_RE.search(line):
                lo = max(0, idx - 2)
                hi = min(len(lines), idx + 8)
                failures.append(("", "\n".join(lines[lo:hi])))
                break
    return failures


def _parse_llvm_cov_summary(cov_output: str, coverage_json_path: Path | None = None) -> tuple[float, list[str]]:
    """Parse coverage % and uncovered line hints from llvm-cov JSON export or text output."""
    if coverage_json_path is not None and coverage_json_path.is_file():
        try:
            data = json.loads(coverage_json_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                entries = data.get("data")
                if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                    totals = entries[0].get("totals")
                    if isinstance(totals, dict):
                        lines_blk = totals.get("lines")
                        if isinstance(lines_blk, dict):
                            pct = float(lines_blk.get("percent") or 0.0)
                            return round(pct, 2), []
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    if cov_output:
        try:
            parsed = json.loads(cov_output.strip())
            if isinstance(parsed, dict):
                if "coverage_pct" in parsed:
                    return round(float(parsed["coverage_pct"]), 2), list(parsed.get("uncovered_lines") or [])
                entries = parsed.get("data")
                if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                    totals = entries[0].get("totals") or {}
                    lines_blk = totals.get("lines") or {}
                    if "percent" in lines_blk:
                        return round(float(lines_blk["percent"]), 2), []
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        m = re.search(r"TOTAL.*?(\d+(?:\.\d+)?)%", cov_output)
        if m:
            return round(float(m.group(1)), 2), []
    return 0.0, []


def _count_invariants_in_workspace(workspace: StagedWorkspace) -> int:
    count = 0
    for rel in workspace.list_files():
        if not rel.endswith(".rs"):
            continue
        text = workspace.read_file(rel)
        count += len(re.findall(r"#\[(?:test|ephyra::property)\]|assert!|assert_eq!|prop_assert", text))
    return count


def _atomic_promote_directory(src_staging_dir: Path, custom_dest_dir: Path) -> None:
    """Atomically promote staged crate files into `/data/harnesses/custom/<subsystem>/`."""
    custom_root = custom_dest_dir.parent
    custom_root.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(custom_root):
        raise ValueError(f"Custom harnesses root must not be a symlink: {custom_root}")

    pid = os.getpid()
    nonce = int(time.time() * 1000)
    tmp_stage = custom_root / f".promote_{custom_dest_dir.name}_{pid}_{nonce}"
    backup_dir = custom_root / f".backup_{custom_dest_dir.name}_{pid}_{nonce}"

    if tmp_stage.exists():
        shutil.rmtree(tmp_stage)
    tmp_stage.mkdir(parents=True, exist_ok=True)

    for item in src_staging_dir.rglob("*"):
        if _is_reparse_or_symlink(item):
            continue
        rel = item.relative_to(src_staging_dir)
        rel_posix = rel.as_posix()
        if (
            rel_posix == StagedWorkspace.CHECKPOINT_FILE
            or rel_posix.startswith("target/")
            or rel_posix == "target"
            or rel_posix.startswith(".git/")
        ):
            continue
        target_item = tmp_stage / rel
        if item.is_dir():
            target_item.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target_item.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target_item)

    had_existing = custom_dest_dir.exists()
    if had_existing:
        if backup_dir.exists():
            shutil.rmtree(backup_dir)
        os.replace(custom_dest_dir, backup_dir)

    try:
        os.replace(tmp_stage, custom_dest_dir)
    except Exception:
        if had_existing and backup_dir.exists() and not custom_dest_dir.exists():
            try:
                os.replace(backup_dir, custom_dest_dir)
            except OSError:
                pass
        raise
    finally:
        if tmp_stage.exists():
            shutil.rmtree(tmp_stage, ignore_errors=True)
        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)


class CampaignManager:
    """Coordinates bounded Part 2 LLM Ephyra harness hill-climbing campaigns."""

    def __init__(
        self,
        config: FuzzerConfig,
        crash_vault: CrashVault,
        *,
        pause_event: threading.Event | None = None,
        webhook: DiscordWebhookNotifier | None = None,
        backend: BaseAuthorBackend | None = None,
        run_cmd_fn: Callable[..., SubprocessResult] | None = None,
    ) -> None:
        self.config = config
        self.crash_vault = crash_vault
        self.pause_event = pause_event or threading.Event()
        self.webhook = webhook
        self._explicit_backend = backend
        self._run_cmd = run_cmd_fn or run_guarded_subprocess
        self._lock = threading.Lock()
        self._active = False
        self._quota_alert_active = False
        self._status: dict[str, Any] = {
            "active": False,
            "campaign_id": "",
            "subsystem": "",
            "backend": config.llm_backend,
            "status": "idle",
            "rounds_run": 0,
            "max_rounds": config.llm_max_rounds,
            "spent_usd": 0.0,
            "max_usd": config.llm_max_usd,
            "best_coverage_pct": 0.0,
            "crashes_recorded": 0,
            "last_stop_reason": "",
            "last_updated_at": "",
            "history": [],
        }

    def is_active(self) -> bool:
        with self._lock:
            return self._active

    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._status)
            snap["history"] = list(self._status["history"])
            return snap

    def _update_status(self, **updates: Any) -> None:
        with self._lock:
            self._status.update(updates)
            self._status["last_updated_at"] = _utc_now_iso()

    def _build_backend(self, backend_name: str = "") -> BaseAuthorBackend:
        if self._explicit_backend is not None and (
            not backend_name or backend_name == self._explicit_backend.name
        ):
            return self._explicit_backend
        return create_author_backend(self.config, backend_override=backend_name)

    def check_credits(self, *, backend_name: str = "", force: bool = True) -> CreditCheckResult:
        backend = self._build_backend(backend_name)
        return backend.check_credits(force=force)

    def _make_build_env(self, build_dir: Path | None, temp_home: Path) -> dict[str, str]:
        extra: dict[str, str] = {
            "CC": "clang-20",
            "CXX": "clang++-20",
            "HOME": str(temp_home),
            "CARGO_HOME": str(self.config.ephyra_dir / ".cargo"),
            "CARGO_NET_OFFLINE": "true",
            "CARGO_TARGET_DIR": str(self.config.work_dir / "ephyra_staging_target"),
            "EPHYRA_DIR": str(self.config.ephyra_dir),
            "EPHYRA_BUDGET_MS": "15000",
            "EPHYRA_TESTS": str(min(500, self.config.ephyra_tests_per_slot)),
            "EPHYRA_FAILURES": str(self.config.ephyra_failures_cap),
        }
        if build_dir is not None:
            extra["BITCOIN_BUILD_DIR"] = str(build_dir)
            lib_paths = f"{build_dir / 'lib'}:{build_dir / 'src'}"
            extra["LIBRARY_PATH"] = lib_paths
            extra["LD_LIBRARY_PATH"] = lib_paths
        return clean_fuzz_env(extra_env=extra)

    def _assemble_prompts(
        self,
        *,
        subsystem: str,
        workspace: StagedWorkspace,
        worktree_dir: Path | None,
        uncovered_lines: list[str],
        last_error: str,
        round_idx: int,
    ) -> tuple[str, str]:
        startup_md = _read_bounded_text(self.config.ephyra_dir / "STARTUP.md", limit=5000)
        api_md = _read_bounded_text(self.config.ephyra_dir / "API.md", limit=5000)
        ref_cargo = _read_bounded_text(
            self.config.ephyra_dir / "cluster-mempool" / "Cargo.toml",
            limit=2500,
        )
        ref_lib = _read_bounded_text(
            self.config.ephyra_dir / "cluster-mempool" / "src" / "lib.rs",
            limit=3000,
        )
        headers_ctx = _collect_cpp_header_context(worktree_dir, subsystem, limit_chars=6000)

        staged_snapshot_parts: list[str] = []
        for rel in workspace.list_files()[:12]:
            staged_snapshot_parts.append(f"=== {rel} ===\n{_read_bounded_text(workspace.root / rel, 3000)}")

        system_prompt = (
            "You are an expert Bitcoin Core C++ & Rust property-based fuzzing harness author using Ephyra.\n"
            "Write deterministic, clean, self-contained Rust Ephyra harness files for the target subsystem.\n"
            "Respond with a JSON object of the form "
            '{"files": {"Cargo.toml": "...", "src/lib.rs": "..."}, "notes": "..."}.\n'
            "Use ONLY relative paths inside the staged harness workspace; NEVER attempt to modify Bitcoin Core C++ files."
        )
        user_sections = [
            f"Target subsystem: {subsystem}",
            f"Round: {round_idx}/{self.config.llm_max_rounds}",
        ]
        if startup_md:
            user_sections.append(f"## Ephyra STARTUP.md\n{startup_md}")
        if api_md:
            user_sections.append(f"## Ephyra API.md\n{api_md}")
        if ref_cargo or ref_lib:
            user_sections.append(f"## Reference Pattern (cluster-mempool)\n{ref_cargo}\n{ref_lib}")
        if headers_ctx:
            user_sections.append(f"## Target C++ Headers (read-only)\n{headers_ctx}")
        if staged_snapshot_parts:
            user_sections.append("## Current Staged Harness Files\n" + "\n".join(staged_snapshot_parts))
        if uncovered_lines:
            user_sections.append("## Uncovered Lines (llvm-cov)\n" + "\n".join(uncovered_lines[:40]))
        if last_error:
            user_sections.append(f"## Previous Round Verification Error\n{last_error[:3000]}")
        return system_prompt, "\n\n".join(user_sections)

    def _run_verification_round(
        self,
        *,
        workspace: StagedWorkspace,
        subsystem: str,
        build_ephyra_cov_dir: Path,
        build_ephyra_san_dir: Path,
        target_sha: str,
        ref_label: str,
        preempt_event: threading.Event | None,
        stop_event: threading.Event | None,
    ) -> dict[str, Any]:
        combined_preempt = preempt_event or self.pause_event
        with tempfile.TemporaryDirectory(prefix="ephyra_home_") as tmp_home_str:
            temp_home = Path(tmp_home_str)
            cov_env = self._make_build_env(build_ephyra_cov_dir, temp_home)
            san_env = self._make_build_env(build_ephyra_san_dir, temp_home)
            ephyra_bin = shutil.which("ephyra") or "/usr/local/bin/ephyra"

            # 1. Build workers + offline cargo test against build_ephyra_cov
            cov_build_res = self._run_cmd(
                ["cargo", "build", "--release", "--offline"],
                cwd=workspace.root,
                env=cov_env,
                timeout_s=300.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if cov_build_res.preempted:
                return {"preempted": True, "error": "Preempted during cov build"}
            build_cov_ok = cov_build_res.returncode == 0
            if not build_cov_ok:
                return {
                    "build_cov_ok": False,
                    "error": f"build_ephyra_cov failed: {cov_build_res.output[-1500:]}",
                }

            cov_test_res = self._run_cmd(
                ["cargo", "test", "--release", "--offline"],
                cwd=workspace.root,
                env=cov_env,
                timeout_s=300.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if cov_test_res.preempted:
                return {"preempted": True, "error": "Preempted during cargo test (cov)"}

            # 2. Build & test against build_ephyra_san
            san_build_res = self._run_cmd(
                ["cargo", "test", "--release", "--offline"],
                cwd=workspace.root,
                env=san_env,
                timeout_s=300.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if san_build_res.preempted:
                return {"preempted": True, "error": "Preempted during build_ephyra_san"}
            build_san_ok = san_build_res.returncode == 0
            tests_ok = cov_test_res.returncode == 0 and san_build_res.returncode == 0

            # 3. `ephyra check`
            ephyra_check_res = self._run_cmd(
                [ephyra_bin, "check"],
                cwd=workspace.root,
                env=san_env,
                timeout_s=180.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if ephyra_check_res.preempted:
                return {"preempted": True, "error": "Preempted during ephyra check"}
            ephyra_check_ok = ephyra_check_res.returncode == 0

            # 4. `check_shrinker` verification
            all_test_out = "\n".join(
                [cov_test_res.output, san_build_res.output, ephyra_check_res.output]
            )
            failures = _extract_shrunk_failures(all_test_out)
            shrinker_res = self._run_cmd(
                [ephyra_bin, "check-shrinker"],
                cwd=workspace.root,
                env=san_env,
                timeout_s=120.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if shrinker_res.preempted:
                return {"preempted": True, "error": "Preempted during check_shrinker"}
            shrinker_ok = shrinker_res.returncode == 0

            # Replay any shrunk EPHYRA_REPLAY counterexamples deterministically & record in CrashVault
            recorded_count = 0
            for replay_tok, trace_excerpt in failures:
                replay_env = dict(san_env)
                if replay_tok:
                    replay_env["EPHYRA_REPLAY"] = replay_tok
                    rep_res = self._run_cmd(
                        ["cargo", "test", "--release", "--offline"],
                        cwd=workspace.root,
                        env=replay_env,
                        timeout_s=120.0,
                        max_ram_gb=float(self.config.max_ram_gb),
                        min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                        preempt_event=combined_preempt,
                        stop_event=stop_event,
                    )
                    if rep_res.returncode == 0 and shrinker_ok:
                        continue
                record, is_new = self.crash_vault.record_crash(
                    engine="ephyra",
                    target=subsystem,
                    target_sha=target_sha,
                    ref_label=ref_label,
                    trace_text=trace_excerpt or all_test_out[-2000:],
                    ephyra_replay_text=replay_tok,
                    deterministic=True,
                    build_flags="ephyra_san",
                    repro_cmd=f"EPHYRA_REPLAY={replay_tok} cargo test --release --offline" if replay_tok else "",
                )
                if is_new:
                    recorded_count += 1
                    if self.webhook is not None:
                        self.webhook.notify_crash(record, is_new=True)

            # 5. `llvm-cov` coverage report
            cov_json_path = self.config.coverage_dir / f"ephyra_{subsystem}.json"
            self.config.coverage_dir.mkdir(parents=True, exist_ok=True)
            llvm_cov_res = self._run_cmd(
                ["llvm-cov", "export", "--summary-only"],
                cwd=workspace.root,
                env=cov_env,
                timeout_s=120.0,
                max_ram_gb=float(self.config.max_ram_gb),
                min_host_free_ram_gb=float(self.config.min_host_free_ram_gb),
                preempt_event=combined_preempt,
                stop_event=stop_event,
            )
            if llvm_cov_res.preempted:
                return {"preempted": True, "error": "Preempted during llvm-cov"}
            cov_pct, uncovered_lines = _parse_llvm_cov_summary(
                llvm_cov_res.output if llvm_cov_res.returncode == 0 else "",
                cov_json_path,
            )

            err_parts: list[str] = []
            if not build_san_ok:
                err_parts.append(f"build_ephyra_san failed: {san_build_res.output[-800:]}")
            if not tests_ok:
                err_parts.append(f"cargo test failed: {cov_test_res.output[-800:]}")
            if not ephyra_check_ok:
                err_parts.append(f"ephyra check failed: {ephyra_check_res.output[-600:]}")
            if not shrinker_ok:
                err_parts.append(f"check_shrinker failed: {shrinker_res.output[-600:]}")

            return {
                "preempted": False,
                "build_cov_ok": build_cov_ok,
                "build_san_ok": build_san_ok,
                "tests_ok": tests_ok,
                "ephyra_check_ok": ephyra_check_ok,
                "shrinker_ok": shrinker_ok,
                "coverage_pct": cov_pct,
                "uncovered_lines": uncovered_lines,
                "new_failures": len(failures),
                "crashes_recorded": recorded_count,
                "invariants_count": _count_invariants_in_workspace(workspace),
                "error": "; ".join(err_parts),
            }

    def run_campaign(
        self,
        *,
        subsystem: str = "",
        backend_name: str = "",
        worktree_dir: Path | None = None,
        build_ephyra_cov_dir: Path | None = None,
        build_ephyra_san_dir: Path | None = None,
        target_sha: str = "",
        ref_label: str = "master",
        force: bool = False,
        campaign_id: str = "",
        preempt_event: threading.Event | None = None,
        stop_event: threading.Event | None = None,
    ) -> CampaignResult:
        """Run a bounded LLM hill-climbing campaign with preflight and Promotion Gate."""
        chosen_subsystem = validate_target_name((subsystem or "cluster_mempool").strip())
        chosen_backend = (backend_name or self.config.llm_backend or "deepseek_api").strip().lower()
        campaign_id = campaign_id.strip() or f"camp_{chosen_subsystem}_{uuid.uuid4().hex[:10]}"
        staging_root = self.config.harnesses_dir / "staging"
        custom_root = self.config.harnesses_dir / "custom"

        if not self.config.llm_enabled and not force:
            return CampaignResult(
                campaign_id=campaign_id,
                subsystem=chosen_subsystem,
                backend=chosen_backend,
                status="blocked",
                promoted=False,
                rounds_run=0,
                total_spent_usd=0.0,
                best_coverage_pct=0.0,
                crashes_recorded=0,
                stop_reason="Part 2 LLM authoring is disabled (llm_enabled=false).",
                staging_dir=str(staging_root / chosen_subsystem),
            )

        if self.pause_event.is_set() or (preempt_event is not None and preempt_event.is_set()):
            return CampaignResult(
                campaign_id=campaign_id,
                subsystem=chosen_subsystem,
                backend=chosen_backend,
                status="blocked",
                promoted=False,
                rounds_run=0,
                total_spent_usd=0.0,
                best_coverage_pct=0.0,
                crashes_recorded=0,
                stop_reason="audit-worker is busy; refusing Part 2 campaign.",
                staging_dir=str(staging_root / chosen_subsystem),
            )

        with self._lock:
            if self._active:
                return CampaignResult(
                    campaign_id=campaign_id,
                    subsystem=chosen_subsystem,
                    backend=chosen_backend,
                    status="blocked",
                    promoted=False,
                    rounds_run=0,
                    total_spent_usd=0.0,
                    best_coverage_pct=0.0,
                    crashes_recorded=0,
                    stop_reason="Another Part 2 campaign is already active.",
                    staging_dir=str(staging_root / chosen_subsystem),
                )
            self._active = True

        try:
            backend = self._build_backend(chosen_backend)
            credit_res = backend.check_credits(force=True)
            if not credit_res.ok:
                reason = f"Credit/quota check failed: {credit_res.reason or credit_res.summary}"
                should_notify = False
                with self._lock:
                    if not self._quota_alert_active:
                        self._quota_alert_active = True
                        should_notify = True
                if should_notify and self.webhook is not None:
                    self.webhook.notify_quota_blocked(
                        backend=backend.name,
                        reason=credit_res.reason,
                        summary=credit_res.summary,
                    )
                self._update_status(
                    active=False,
                    campaign_id=campaign_id,
                    subsystem=chosen_subsystem,
                    backend=backend.name,
                    status="blocked",
                    last_stop_reason=reason,
                )
                return CampaignResult(
                    campaign_id=campaign_id,
                    subsystem=chosen_subsystem,
                    backend=backend.name,
                    status="blocked",
                    promoted=False,
                    rounds_run=0,
                    total_spent_usd=0.0,
                    best_coverage_pct=0.0,
                    crashes_recorded=0,
                    stop_reason=reason,
                    staging_dir=str(staging_root / chosen_subsystem),
                )
            with self._lock:
                self._quota_alert_active = False

            workspace = StagedWorkspace(staging_root, chosen_subsystem)
            workspace.ensure_initialized()
            checkpoint = workspace.load_checkpoint() or {}

            cov_dir = build_ephyra_cov_dir or (self.config.data_dir / "build_ephyra_cov")
            san_dir = build_ephyra_san_dir or (self.config.data_dir / "build_ephyra_san")

            start_round = int(checkpoint.get("next_round") or 1)
            total_spent = float(checkpoint.get("total_spent_usd") or 0.0)
            best_cov = float(checkpoint.get("best_coverage_pct") or 0.0)
            flat_rounds = int(checkpoint.get("flat_rounds") or 0)
            uncovered_lines: list[str] = list(checkpoint.get("uncovered_lines") or [])
            last_error = str(checkpoint.get("last_error") or "")
            total_crashes = 0
            rounds: list[CampaignRoundResult] = []
            last_good_gate: dict[str, Any] | None = None
            stop_reason = "max_rounds_reached"
            final_status = "completed"

            self._update_status(
                active=True,
                campaign_id=campaign_id,
                subsystem=chosen_subsystem,
                backend=backend.name,
                status="running",
                rounds_run=0,
                max_rounds=self.config.llm_max_rounds,
                spent_usd=round(total_spent, 6),
                max_usd=self.config.llm_max_usd,
                best_coverage_pct=best_cov,
                crashes_recorded=0,
                last_stop_reason="",
            )

            for round_idx in range(start_round, self.config.llm_max_rounds + 1):
                if (
                    self.pause_event.is_set()
                    or (preempt_event is not None and preempt_event.is_set())
                    or (stop_event is not None and stop_event.is_set())
                ):
                    final_status = "preempted"
                    stop_reason = "preempted_checkpoint"
                    workspace.save_checkpoint(
                        {
                            "campaign_id": campaign_id,
                            "next_round": round_idx,
                            "total_spent_usd": total_spent,
                            "best_coverage_pct": best_cov,
                            "flat_rounds": flat_rounds,
                            "uncovered_lines": uncovered_lines,
                            "last_error": last_error,
                        }
                    )
                    break

                if total_spent >= self.config.llm_max_usd:
                    final_status = "stopped_budget"
                    stop_reason = f"USD spend cap reached (${total_spent:.4f} >= ${self.config.llm_max_usd:.2f})"
                    break

                sys_prompt, usr_prompt = self._assemble_prompts(
                    subsystem=chosen_subsystem,
                    workspace=workspace,
                    worktree_dir=worktree_dir,
                    uncovered_lines=uncovered_lines,
                    last_error=last_error,
                    round_idx=round_idx,
                )
                turn: AuthorTurnResult = backend.generate_round(
                    system_prompt=sys_prompt,
                    user_prompt=usr_prompt,
                    workspace_dir=workspace.root,
                    timeout_s=300.0,
                    preempt_event=preempt_event or self.pause_event,
                )
                total_spent += max(0.0, float(turn.estimated_usd))

                if turn.preempted:
                    final_status = "preempted"
                    stop_reason = "preempted_during_llm_turn"
                    workspace.save_checkpoint(
                        {
                            "campaign_id": campaign_id,
                            "next_round": round_idx,
                            "total_spent_usd": total_spent,
                            "best_coverage_pct": best_cov,
                            "flat_rounds": flat_rounds,
                            "uncovered_lines": uncovered_lines,
                            "last_error": last_error,
                        }
                    )
                    rounds.append(
                        CampaignRoundResult(
                            round_index=round_idx,
                            ok=False,
                            spent_usd=turn.estimated_usd,
                            preempted=True,
                            error=turn.error,
                        )
                    )
                    break

                if not turn.ok:
                    last_error = redact_secrets(turn.error or "LLM round failed")
                    rounds.append(
                        CampaignRoundResult(
                            round_index=round_idx,
                            ok=False,
                            spent_usd=turn.estimated_usd,
                            error=last_error,
                        )
                    )
                    flat_rounds += 1
                    self._update_status(
                        rounds_run=len(rounds),
                        spent_usd=round(total_spent, 6),
                    )
                    if flat_rounds >= self.config.llm_flat_rounds_stop:
                        final_status = "stopped_flat"
                        stop_reason = f"Stopped after {flat_rounds} flat/failing rounds"
                        break
                    continue

                write_errors: list[str] = []
                for rel_path, file_content in turn.proposed_files.items():
                    try:
                        workspace.write_file(rel_path, file_content)
                    except ValueError as exc:
                        write_errors.append(str(exc))

                if write_errors and not turn.proposed_files:
                    last_error = "; ".join(write_errors)
                elif write_errors:
                    last_error = "Rejected unsafe file paths: " + "; ".join(write_errors)

                v = self._run_verification_round(
                    workspace=workspace,
                    subsystem=chosen_subsystem,
                    build_ephyra_cov_dir=cov_dir,
                    build_ephyra_san_dir=san_dir,
                    target_sha=target_sha,
                    ref_label=ref_label,
                    preempt_event=preempt_event,
                    stop_event=stop_event,
                )
                if v.get("preempted"):
                    final_status = "preempted"
                    stop_reason = str(v.get("error") or "preempted_during_verification")
                    workspace.save_checkpoint(
                        {
                            "campaign_id": campaign_id,
                            "next_round": round_idx,
                            "total_spent_usd": total_spent,
                            "best_coverage_pct": best_cov,
                            "flat_rounds": flat_rounds,
                            "uncovered_lines": uncovered_lines,
                            "last_error": last_error,
                        }
                    )
                    rounds.append(
                        CampaignRoundResult(
                            round_index=round_idx,
                            ok=False,
                            spent_usd=turn.estimated_usd,
                            preempted=True,
                            error=stop_reason,
                        )
                    )
                    break

                cov_pct = float(v.get("coverage_pct") or 0.0)
                delta = cov_pct - best_cov
                if cov_pct > best_cov:
                    best_cov = cov_pct
                uncovered_lines = list(v.get("uncovered_lines") or [])
                new_failures = int(v.get("new_failures") or 0)
                total_crashes += int(v.get("crashes_recorded") or 0)
                last_error = str(v.get("error") or "")

                round_ok = bool(
                    v.get("build_cov_ok")
                    and v.get("build_san_ok")
                    and v.get("tests_ok")
                    and v.get("ephyra_check_ok")
                    and v.get("shrinker_ok")
                )
                invariants_count = int(v.get("invariants_count") or 0)
                if round_ok and (cov_pct > 0.0 or invariants_count > 0 or new_failures > 0):
                    last_good_gate = v

                rounds.append(
                    CampaignRoundResult(
                        round_index=round_idx,
                        ok=round_ok,
                        build_cov_ok=bool(v.get("build_cov_ok")),
                        build_san_ok=bool(v.get("build_san_ok")),
                        tests_ok=bool(v.get("tests_ok")),
                        ephyra_check_ok=bool(v.get("ephyra_check_ok")),
                        shrinker_ok=bool(v.get("shrinker_ok")),
                        coverage_pct=cov_pct,
                        coverage_delta_pct=round(delta, 2),
                        new_failures=new_failures,
                        invariants_count=invariants_count,
                        spent_usd=turn.estimated_usd,
                        error=last_error,
                    )
                )

                if new_failures == 0 and delta < 0.5:
                    flat_rounds += 1
                else:
                    flat_rounds = 0

                self._update_status(
                    rounds_run=len(rounds),
                    spent_usd=round(total_spent, 6),
                    best_coverage_pct=best_cov,
                    crashes_recorded=total_crashes,
                )

                if total_spent >= self.config.llm_max_usd:
                    final_status = "stopped_budget"
                    stop_reason = f"USD spend cap reached (${total_spent:.4f} >= ${self.config.llm_max_usd:.2f})"
                    break
                if flat_rounds >= self.config.llm_flat_rounds_stop:
                    final_status = "stopped_flat"
                    stop_reason = (
                        f"Stopped after {flat_rounds} flat rounds (0 new failures, <0.5% cov gain)"
                    )
                    break

            promoted = False
            custom_dest_str = ""
            if final_status != "preempted" and last_good_gate is not None:
                custom_dest = custom_root / chosen_subsystem
                _atomic_promote_directory(workspace.root, custom_dest)
                promoted = True
                custom_dest_str = str(custom_dest)
                final_status = "promoted"
                stop_reason = f"Promoted to {custom_dest} ({stop_reason})"
            elif final_status == "completed" and last_good_gate is None:
                final_status = "failed"
                if stop_reason == "max_rounds_reached":
                    stop_reason = "Promotion Gate not satisfied (cov+san+ephyra check+shrinker+positive coverage/invariants required)."

            if final_status != "preempted":
                workspace.clear_checkpoint()

            result = CampaignResult(
                campaign_id=campaign_id,
                subsystem=chosen_subsystem,
                backend=backend.name,
                status=final_status,
                promoted=promoted,
                rounds_run=len(rounds),
                total_spent_usd=round(total_spent, 6),
                best_coverage_pct=best_cov,
                crashes_recorded=total_crashes,
                stop_reason=stop_reason,
                rounds=rounds,
                staging_dir=str(workspace.root),
                custom_dir=custom_dest_str,
            )
            with self._lock:
                self._status["active"] = False
                self._status["status"] = final_status
                self._status["last_stop_reason"] = stop_reason
                self._status["last_updated_at"] = _utc_now_iso()
                self._status["history"].append(
                    {
                        "campaign_id": campaign_id,
                        "subsystem": chosen_subsystem,
                        "backend": backend.name,
                        "status": final_status,
                        "promoted": promoted,
                        "rounds_run": len(rounds),
                        "spent_usd": round(total_spent, 6),
                        "best_coverage_pct": best_cov,
                        "stop_reason": stop_reason,
                        "finished_at": _utc_now_iso(),
                    }
                )
                if len(self._status["history"]) > 20:
                    self._status["history"] = self._status["history"][-20:]
            return result
        finally:
            with self._lock:
                self._active = False


__all__ = [
    "CampaignManager",
    "CampaignResult",
    "CampaignRoundResult",
    "StagedWorkspace",
]
