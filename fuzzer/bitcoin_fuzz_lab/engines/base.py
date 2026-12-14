"""Shared engine result contract and corpus/dictionary helpers."""

from __future__ import annotations

import hashlib
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import FuzzerConfig, validate_target_name

_LIBFUZZER_DONE_RE = re.compile(r"Done\s+(\d+)\s+runs")
_LIBFUZZER_STAT_RE = re.compile(r"stat::number_of_executed_units:\s*(\d+)")


@dataclass(slots=True)
class EngineSlotResult:
    """Normalized outcome returned by every fuzzing/property/replay engine slot."""

    engine: str
    target: str
    ok: bool
    duration_s: float = 0.0
    execs: int = 0
    new_seeds: int = 0
    crashes_found: int = 0
    preempted: bool = False
    skipped_reason: str = ""
    coverage_pct: float | None = None
    details: dict[str, Any] = field(default_factory=dict)


def find_dict_file(qa_assets_dir: Path, target: str) -> Path | None:
    """Locate a matching libFuzzer/AFL/Honggfuzz dictionary in qa-assets/fuzz_dicts/."""
    safe_target = validate_target_name(target)
    dicts_dir = Path(qa_assets_dir) / "fuzz_dicts"
    if not dicts_dir.is_dir():
        return None
    for cand in (dicts_dir / f"{safe_target}.dict", dicts_dir / safe_target):
        if cand.is_file():
            return cand
    return None


def find_qa_seed_dir(qa_assets_dir: Path, target: str) -> Path | None:
    """Locate non-empty seed directory in qa-assets/fuzz_corpora/<target>."""
    safe_target = validate_target_name(target)
    qa_root = Path(qa_assets_dir)
    for cand in (qa_root / "fuzz_corpora" / safe_target, qa_root / safe_target):
        if cand.is_dir() and any(p.is_file() for p in cand.iterdir()):
            return cand
    return None


def staging_seeds_dir(config: FuzzerConfig, engine: str, target: str) -> Path:
    safe_target = validate_target_name(target)
    return Path(config.work_dir) / "staging_seeds" / engine / safe_target


def staging_crashes_dir(config: FuzzerConfig, engine: str, target: str) -> Path:
    safe_target = validate_target_name(target)
    return Path(config.work_dir) / "staging_crashes" / engine / safe_target


def shared_corpus_dir(config: FuzzerConfig, target: str) -> Path:
    safe_target = validate_target_name(target)
    return Path(config.corpora_dir) / safe_target


def ensure_nonempty_seed_dir(
    config: FuzzerConfig,
    target: str,
    fallback_dir: Path,
) -> Path:
    """Return a non-empty seed directory for engines (e.g. AFL++) that require >=1 seed."""
    qa_dir = find_qa_seed_dir(Path(config.qa_assets_dir), target)
    if qa_dir is not None:
        return qa_dir
    corp_dir = shared_corpus_dir(config, target)
    if corp_dir.is_dir() and any(p.is_file() for p in corp_dir.iterdir()):
        return corp_dir
    fallback_dir.mkdir(parents=True, exist_ok=True)
    if not any(p.is_file() for p in fallback_dir.iterdir()):
        (fallback_dir / "seed_empty").write_bytes(b"\x00")
    return fallback_dir


def export_files_by_sha256(
    src_dirs: list[Path],
    dest_dir: Path,
    *,
    ignore_names: set[str] | None = None,
) -> int:
    """Copy files from src_dirs into dest_dir keyed by SHA-256; return newly added count."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    ignored = ignore_names or {"README.txt", ".state"}
    added = 0
    for sdir in src_dirs:
        if not sdir.is_dir():
            continue
        for item in sorted(sdir.iterdir(), key=lambda p: p.name):
            if not item.is_file() or item.name in ignored or item.name.startswith("."):
                continue
            try:
                data = item.read_bytes()
            except OSError:
                continue
            digest = hashlib.sha256(data).hexdigest()
            dst = dest_dir / digest
            if not dst.exists():
                try:
                    shutil.copy2(item, dst)
                    added += 1
                except OSError:
                    pass
    return added


def parse_libfuzzer_runs(output: str) -> int:
    """Parse libFuzzer execution count from stdout/stderr."""
    done_matches = _LIBFUZZER_DONE_RE.findall(output or "")
    if done_matches:
        return int(done_matches[-1])
    stat_m = _LIBFUZZER_STAT_RE.search(output or "")
    if stat_m:
        return int(stat_m.group(1))
    return 0
