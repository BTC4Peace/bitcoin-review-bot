"""60/40 fork-divergent target discovery and persistent weighted round-robin planner."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name
from bitcoin_fuzz_lab.git_builder import run_git
from bitcoin_fuzz_lab.process_guard import clean_fuzz_env, run_guarded_subprocess

logger = logging.getLogger("bitcoin_fuzz_lab.target_planner")

_FUZZ_TARGET_RE = re.compile(
    r"\bFUZZ_TARGET(?:_INIT)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)"
)
_INCLUDE_RE = re.compile(r'^\s*#include\s+[<"]([^>"]+)[>"]', re.MULTILINE)

BUILTIN_CLUSTER_MEMPOOL_SUITES: tuple[str, ...] = (
    "txgraph_model",
    "txgraph_meta",
    "cluster_lin",
    "mempool_cluster",
    "mini_miner_prop",
)

_CLUSTER_MEMPOOL_SOURCES: tuple[str, ...] = (
    "src/txgraph.h",
    "src/txgraph.cpp",
    "src/cluster_linearize.h",
    "src/txmempool.h",
    "src/txmempool.cpp",
    "src/node/mini_miner.h",
    "src/node/mini_miner.cpp",
)


@dataclass(frozen=True, slots=True)
class TargetDescriptor:
    """Describes a fuzz target or Ephyra property suite scheduled by TargetPlanner."""

    name: str
    kind: str  # "libfuzzer" | "ephyra"
    tier: str  # "A" | "B"
    source_files: tuple[str, ...] = ()
    suite_path: str = ""


def _normalize_rel_path(path: str) -> str:
    norm = (path or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _validate_git_ref(ref: str, label: str = "ref") -> str:
    if not isinstance(ref, str) or not ref.strip():
        raise ValueError(f"{label} must be non-empty")
    clean = ref.strip()
    if (
        clean.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in clean)
        or ".." in clean
        or "@{" in clean
        or "\\" in clean
    ):
        raise ValueError(f"Unsafe {label}: {ref!r}")
    return clean


def _scan_cpp_fuzz_sources(worktree_dir: Path) -> dict[str, tuple[str, ...]]:
    """Map C++ fuzz target name -> tuple of source/include paths in src/."""
    mapping: dict[str, set[str]] = {}
    src_dir = worktree_dir / "src"
    if not src_dir.is_dir():
        return {}

    fuzz_files: list[Path] = []
    for p in src_dir.rglob("*.cpp"):
        rel = _normalize_rel_path(str(p.relative_to(worktree_dir)))
        if "/test/fuzz/" in f"/{rel}":
            fuzz_files.append(p)

    for cpp_path in sorted(fuzz_files):
        try:
            text = cpp_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel_cpp = _normalize_rel_path(str(cpp_path.relative_to(worktree_dir)))
        includes = {rel_cpp}
        for inc_m in _INCLUDE_RE.finditer(text):
            inc = _normalize_rel_path(inc_m.group(1))
            if inc:
                includes.add(inc if inc.startswith("src/") else f"src/{inc}")
        for tgt_m in _FUZZ_TARGET_RE.finditer(text):
            tgt = tgt_m.group(1)
            try:
                safe_tgt = validate_target_name(tgt)
            except ValueError:
                continue
            mapping.setdefault(safe_tgt, set()).update(includes)

    return {k: tuple(sorted(v)) for k, v in mapping.items()}


def discover_cpp_fuzz_targets(
    worktree_dir: Path,
    fuzz_bin: Path | None = None,
) -> list[str]:
    """Discover C++ fuzz targets via PRINT_ALL_FUZZ_TARGETS_AND_ABORT=1 plus static source scan."""
    discovered: list[str] = []
    seen: set[str] = set()

    if fuzz_bin is not None and fuzz_bin.is_file():
        try:
            res = run_guarded_subprocess(
                [str(fuzz_bin)],
                cwd=worktree_dir if worktree_dir.is_dir() else fuzz_bin.parent,
                env=clean_fuzz_env(extra_env={"PRINT_ALL_FUZZ_TARGETS_AND_ABORT": "1"}),
                timeout_s=30.0,
                low_priority=True,
                max_ram_gb=0.0,
                min_host_free_ram_gb=0.0,
            )
            if res.returncode == 0 or res.output:
                for line in res.output.splitlines():
                    cand = line.strip()
                    if not cand or " " in cand:
                        continue
                    try:
                        safe = validate_target_name(cand)
                    except ValueError:
                        continue
                    if safe not in seen:
                        seen.add(safe)
                        discovered.append(safe)
        except OSError as exc:
            logger.debug("Runtime fuzz target enumeration failed for %s: %s", fuzz_bin, exc)

    static_map = _scan_cpp_fuzz_sources(worktree_dir)
    for tgt in sorted(static_map):
        if tgt not in seen:
            seen.add(tgt)
            discovered.append(tgt)
    return discovered


def discover_ephyra_suites(
    ephyra_dir: Path,
    custom_harnesses_dir: Path,
) -> list[TargetDescriptor]:
    """Discover built-in cluster-mempool suites and custom /data/harnesses/custom/* crates."""
    suites: list[TargetDescriptor] = []
    nested_cluster_dir = Path(ephyra_dir) / "case-studies" / "bitcoin" / "cluster-mempool"
    cluster_dir = nested_cluster_dir if nested_cluster_dir.is_dir() else (Path(ephyra_dir) / "cluster-mempool")
    if cluster_dir.is_dir():
        for name in BUILTIN_CLUSTER_MEMPOOL_SUITES:
            suites.append(
                TargetDescriptor(
                    name=name,
                    kind="ephyra",
                    tier="B",
                    source_files=_CLUSTER_MEMPOOL_SOURCES,
                    suite_path=str(cluster_dir),
                )
            )

    custom_root = Path(custom_harnesses_dir)
    if custom_root.is_dir():
        for entry in sorted(custom_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            if not (entry / "Cargo.toml").is_file():
                continue
            try:
                safe_name = validate_target_name(entry.name)
            except ValueError:
                continue
            suites.append(
                TargetDescriptor(
                    name=safe_name,
                    kind="ephyra",
                    tier="B",
                    source_files=(),
                    suite_path=str(entry),
                )
            )
    return suites


def compute_fork_divergent_files(
    worktree_dir: Path,
    *,
    target_ref: str = "HEAD",
    upstream_ref: str = "upstream/master",
    recent_days: int = 30,
) -> set[str]:
    """Return src/ files divergent from upstream/master or touched in the last recent_days."""
    if not worktree_dir.is_dir():
        return set()
    t_ref = _validate_git_ref(target_ref, "target_ref")
    u_ref = _validate_git_ref(upstream_ref, "upstream_ref")
    days = max(1, int(recent_days))

    divergent: set[str] = set()

    # 1. Fork diff against merge-base with upstream_ref
    mb_proc = run_git(
        ["merge-base", u_ref, t_ref],
        cwd=worktree_dir,
        timeout_s=30.0,
        check=False,
    )
    if mb_proc.returncode == 0 and mb_proc.stdout.strip():
        merge_base = mb_proc.stdout.strip()
        diff_proc = run_git(
            ["diff", "--name-only", f"{merge_base}..{t_ref}", "--", "src/"],
            cwd=worktree_dir,
            timeout_s=60.0,
            check=False,
        )
        if diff_proc.returncode == 0:
            for line in diff_proc.stdout.splitlines():
                rel = _normalize_rel_path(line)
                if rel:
                    divergent.add(rel)

    # 2. Recent activity window on target_ref
    log_proc = run_git(
        ["log", f"--since={days} days ago", "--name-only", "--pretty=format:", t_ref, "--", "src/"],
        cwd=worktree_dir,
        timeout_s=60.0,
        check=False,
    )
    if log_proc.returncode == 0:
        for line in log_proc.stdout.splitlines():
            rel = _normalize_rel_path(line)
            if rel:
                divergent.add(rel)

    return divergent


def _path_tokens(rel_path: str) -> set[str]:
    norm = _normalize_rel_path(rel_path).lower()
    stem = Path(norm).stem.lower()
    parts = [p for p in re.split(r"[/._-]+", norm) if p and p not in ("src", "cpp", "h", "hpp", "test", "fuzz")]
    tokens = set(parts)
    if stem:
        tokens.add(stem)
    return tokens


def _target_matches_files(
    name: str,
    kind: str,
    source_files: Sequence[str],
    changed_files: set[str],
) -> bool:
    if not changed_files:
        return False

    norm_changed = {_normalize_rel_path(f).lower() for f in changed_files if f}

    # Exact file or include match
    for sf in source_files:
        sf_norm = _normalize_rel_path(sf).lower()
        if sf_norm in norm_changed:
            return True
        sf_stem = Path(sf_norm).stem
        for cf in norm_changed:
            if Path(cf).stem == sf_stem and not sf_norm.endswith("/fuzz.h"):
                return True

    # Subsystem and stem matching
    name_low = name.lower()
    name_tokens = {tok for tok in re.split(r"[_.-]+", name_low) if len(tok) >= 3}

    if kind == "ephyra" and name_low in BUILTIN_CLUSTER_MEMPOOL_SUITES:
        for cf in norm_changed:
            if any(k in cf for k in ("txgraph", "cluster", "mempool", "mini_miner")):
                return True

    for cf in norm_changed:
        cf_tokens = _path_tokens(cf)
        if name_low in cf:
            return True
        # Subsystem aliases (e.g. src/net* -> p2p*, src/script/* -> script*)
        if cf.startswith("src/net") and (
            name_low.startswith(("net", "p2p")) or "net_" in name_low or "p2p_" in name_low
        ):
            return True
        if cf.startswith("src/script/") and "script" in name_low:
            return True
        if ("txgraph" in cf or "cluster" in cf) and ("txgraph" in name_low or "cluster" in name_low):
            return True
        if name_tokens & cf_tokens:
            # Require either stem match or >= 1 specific subsystem token (>= 4 chars)
            if any(len(tok) >= 4 for tok in (name_tokens & cf_tokens)):
                return True

    return False


class TargetPlanner:
    """Maintains Tier A / Tier B target classification and persistent 60/40 round-robin state."""

    def __init__(
        self,
        config: FuzzerConfig,
        *,
        state_path: Path | None = None,
    ) -> None:
        self.config = config
        self.state_path = Path(state_path) if state_path is not None else (Path(config.work_dir) / "planner_state.json")
        self._lock = threading.RLock()
        self._targets: list[TargetDescriptor] = []
        self._tier_a: list[TargetDescriptor] = []
        self._tier_b: list[TargetDescriptor] = []
        self._divergent_files: set[str] = set()
        self._state: dict[str, Any] = self._load_state()

    def _default_state(self) -> dict[str, Any]:
        return {
            "credit": 0.0,
            "tier_a_index": 0,
            "tier_b_index": 0,
            "tier_a_picks": 0,
            "tier_b_picks": 0,
            "override_index": 0,
        }

    def _load_state(self) -> dict[str, Any]:
        default = self._default_state()
        if not self.state_path.is_file():
            return default
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return default
        if not isinstance(raw, dict):
            return default
        return {
            "credit": float(raw.get("credit", 0.0)),
            "tier_a_index": max(0, int(raw.get("tier_a_index", 0))),
            "tier_b_index": max(0, int(raw.get("tier_b_index", 0))),
            "tier_a_picks": max(0, int(raw.get("tier_a_picks", 0))),
            "tier_b_picks": max(0, int(raw.get("tier_b_picks", 0))),
            "override_index": max(0, int(raw.get("override_index", 0))),
        }

    def _save_state(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def refresh(
        self,
        worktree_dir: Path,
        *,
        fuzz_bin: Path | None = None,
        divergent_files: Iterable[str] | None = None,
        upstream_ref: str | None = None,
    ) -> list[TargetDescriptor]:
        """Discover C++ fuzz targets + Ephyra suites and partition into Tier A / Tier B."""
        cpp_source_map = _scan_cpp_fuzz_sources(worktree_dir)
        cpp_targets = discover_cpp_fuzz_targets(worktree_dir, fuzz_bin=fuzz_bin)
        ephyra_suites = discover_ephyra_suites(
            Path(self.config.ephyra_dir),
            Path(self.config.harnesses_dir) / "custom",
        )

        if divergent_files is not None:
            div_set = {_normalize_rel_path(f) for f in divergent_files if f}
        else:
            up_ref = upstream_ref or f"upstream/{self.config.upstream_branch}"
            div_set = compute_fork_divergent_files(
                worktree_dir,
                target_ref="HEAD",
                upstream_ref=up_ref,
            )

        descriptors: list[TargetDescriptor] = []
        for suite in ephyra_suites:
            is_a = _target_matches_files(
                suite.name,
                suite.kind,
                suite.source_files,
                div_set,
            )
            descriptors.append(
                TargetDescriptor(
                    name=suite.name,
                    kind=suite.kind,
                    tier="A" if is_a else "B",
                    source_files=suite.source_files,
                    suite_path=suite.suite_path,
                )
            )

        for tgt in cpp_targets:
            sources = cpp_source_map.get(tgt, ())
            is_a = _target_matches_files(tgt, "libfuzzer", sources, div_set)
            descriptors.append(
                TargetDescriptor(
                    name=tgt,
                    kind="libfuzzer",
                    tier="A" if is_a else "B",
                    source_files=sources,
                    suite_path=str(worktree_dir),
                )
            )

        with self._lock:
            self._divergent_files = div_set
            self._targets = descriptors
            self._tier_a = [d for d in descriptors if d.tier == "A"]
            self._tier_b = [d for d in descriptors if d.tier == "B"]
        return list(descriptors)

    def targets_for_changed_files(self, changed_files: Iterable[str]) -> list[str]:
        """Return target names matching changed_files (used for override PR/SHA targeting)."""
        chg = {_normalize_rel_path(f) for f in changed_files if f}
        with self._lock:
            pool = list(self._targets)
        matched = [
            d.name
            for d in pool
            if _target_matches_files(d.name, d.kind, d.source_files, chg)
        ]
        return matched

    def all_targets(self, *, kind: str | None = None) -> list[TargetDescriptor]:
        with self._lock:
            if kind is None:
                return list(self._targets)
            return [d for d in self._targets if d.kind == kind]

    def select_next(
        self,
        *,
        kind: str | None = None,
        override_targets: Sequence[str] | None = None,
    ) -> TargetDescriptor | None:
        """Select next target using persistent 60/40 weighted round-robin or override filter."""
        with self._lock:
            if override_targets is not None:
                wanted = set(override_targets)
                candidates = [
                    d
                    for d in self._targets
                    if d.name in wanted and (kind is None or d.kind == kind)
                ]
                if not candidates:
                    return None
                idx = self._state["override_index"] % len(candidates)
                chosen = candidates[idx]
                self._state["override_index"] = (idx + 1) % len(candidates)
                self._save_state()
                return chosen

            tier_a = [d for d in self._tier_a if kind is None or d.kind == kind]
            tier_b = [d for d in self._tier_b if kind is None or d.kind == kind]

            if not tier_a and not tier_b:
                return None

            if not tier_b:
                idx = self._state["tier_a_index"] % len(tier_a)
                chosen = tier_a[idx]
                self._state["tier_a_index"] = idx + 1
                self._state["tier_a_picks"] += 1
                self._save_state()
                return chosen

            if not tier_a:
                idx = self._state["tier_b_index"] % len(tier_b)
                chosen = tier_b[idx]
                self._state["tier_b_index"] = idx + 1
                self._state["tier_b_picks"] += 1
                self._save_state()
                return chosen

            weight = float(self.config.fork_tier_a_weight)
            credit = float(self._state["credit"]) + weight
            if credit >= 0.5:
                credit -= 1.0
                idx = self._state["tier_a_index"] % len(tier_a)
                chosen = tier_a[idx]
                self._state["tier_a_index"] = idx + 1
                self._state["tier_a_picks"] += 1
            else:
                idx = self._state["tier_b_index"] % len(tier_b)
                chosen = tier_b[idx]
                self._state["tier_b_index"] = idx + 1
                self._state["tier_b_picks"] += 1

            self._state["credit"] = round(credit, 6)
            self._save_state()
            return chosen

    def tier_counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "total": len(self._targets),
                "tier_a": len(self._tier_a),
                "tier_b": len(self._tier_b),
            }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            a_picks = int(self._state["tier_a_picks"])
            b_picks = int(self._state["tier_b_picks"])
            total_picks = a_picks + b_picks
            return {
                "total_targets": len(self._targets),
                "tier_a_targets": len(self._tier_a),
                "tier_b_targets": len(self._tier_b),
                "divergent_files_count": len(self._divergent_files),
                "fork_tier_a_weight": float(self.config.fork_tier_a_weight),
                "credit": float(self._state["credit"]),
                "tier_a_picks": a_picks,
                "tier_b_picks": b_picks,
                "tier_a_share": round(a_picks / total_picks, 4) if total_picks else 0.0,
            }
