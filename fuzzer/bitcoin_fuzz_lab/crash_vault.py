"""Thread-safe private crash vault with signature normalization and secret redaction."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from bitcoin_fuzz_lab.config import ConfigError, validate_target_name
from bitcoin_fuzz_lab.process_guard import redact_secrets

ALLOWED_CRASH_ARTIFACTS = frozenset({"trace.txt", "reproducer.bin", "ephyra_replay.txt"})
MAX_BASE64_REPRO_BYTES = 4096
MAX_TRACE_TAIL_BYTES = 8192

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_VALGRIND_PREFIX_RE = re.compile(r"^==\d+==\s*")
_PID_RE = re.compile(r"(?:\bpid\s*[=:]\s*\d+|==\d+==|\[\d+\])", re.IGNORECASE)
_RUNTIME_FRAME_MARKERS = (
    "__sanitizer",
    "asan_",
    "ubsan_",
    "libfuzzer",
    "llvm::",
    "__libc_start_main",
    "__interceptor_",
    "fuzzer::",
    "abort",
    "raise",
)
_SRC_PATH_RE = re.compile(r"(?:^|[\s(/\\])((?:src|test)/[A-Za-z0-9_./\\-]+\.(?:cpp|cc|c|h|hpp|rs))(?::(\d+))?")
_FRAME_FUNC_RE = re.compile(r"^\s*#\d+\s+(?:0x[0-9a-fA-F]+\s+)?in\s+([^\s(]+)")
_VALGRIND_AT_RE = re.compile(r"^\s*(?:at|by)\s+(?:0x[0-9a-fA-F]+:\s*)?([^\s(]+)\s*\(([^):]+)(?::\d+)?\)")
_FUZZ_TARGET_FRAME_RE = re.compile(r"\b(FUZZ_TARGET(?:_INIT)?\s*\([^)]*\)|[A-Za-z0-9_]+_fuzz_target\b)")
_EPHYRA_PANIC_RE = re.compile(r"(panicked at\s+.+|invariant\b.+)", re.IGNORECASE)
_SANITIZER_ERR_RE = re.compile(
    r"(?:ERROR:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer):\s*([^\n]+)|"
    r"runtime error:\s*([^\n]+))",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class CrashRecord:
    """Metadata record for a deduplicated private crash artifact."""

    crash_id: str
    discovered_at: str
    last_seen_at: str
    seen_count: int
    engine: str
    target: str
    target_sha: str
    ref_label: str
    signature: str
    deterministic: bool
    build_flags: str
    repro_cmd: str
    input_sha256: str
    input_size_bytes: int


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_volatile(text: str) -> str:
    cleaned = _VALGRIND_PREFIX_RE.sub("", text)
    cleaned = _HEX_ADDR_RE.sub("", cleaned)
    cleaned = _PID_RE.sub("", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _is_runtime_frame(line: str) -> bool:
    lowered = line.lower()
    for marker in _RUNTIME_FRAME_MARKERS:
        if marker in lowered:
            # Allow application FUZZ_TARGET frames even if path contains fuzz
            if marker == "abort" and "abort_on_failed_assume" in lowered:
                continue
            return True
    return False


def normalize_crash_signature(engine: str, target: str, trace_text: str) -> str:
    """Normalize a crash trace into a stable deduplication signature without addresses/PIDs."""
    text = trace_text or ""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    # Ephyra failure/panic line extraction
    for line in lines:
        m_ephyra = _EPHYRA_PANIC_RE.search(line)
        if m_ephyra:
            sig = _strip_volatile(m_ephyra.group(1))
            if sig:
                return sig[:240]

    # Walk stack frames for top application frame (src/... or FUZZ_TARGET)
    for raw_line in lines:
        line = _VALGRIND_PREFIX_RE.sub("", raw_line).strip()
        if not line or _is_runtime_frame(line):
            continue

        m_src = _SRC_PATH_RE.search(line.replace("\\", "/"))
        m_func = _FRAME_FUNC_RE.match(line)
        m_vg = _VALGRIND_AT_RE.match(line)
        m_ft = _FUZZ_TARGET_FRAME_RE.search(line)

        if m_src:
            src_file = m_src.group(1)
            func = ""
            if m_func:
                func = m_func.group(1).split("::")[-1]
            elif m_vg:
                func = m_vg.group(1).split("::")[-1]
            elif m_ft:
                func = m_ft.group(1)
            sig = f"{src_file}:{func}" if func else src_file
            return _strip_volatile(sig)[:240]

        if m_ft:
            return _strip_volatile(m_ft.group(1))[:240]

        if m_vg:
            func = m_vg.group(1).split("::")[-1]
            file_part = m_vg.group(2)
            if not _is_runtime_frame(func):
                return _strip_volatile(f"{file_part}:{func}")[:240]

    # Fallback: sanitizer error summary without volatile addresses/PIDs
    m_san = _SANITIZER_ERR_RE.search(text)
    if m_san:
        err_part = m_san.group(1) or m_san.group(2) or ""
        sig = _strip_volatile(err_part)
        if sig:
            return sig[:240]

    # Last fallback: first non-runtime, non-empty stripped line
    for raw_line in lines:
        line = _strip_volatile(raw_line)
        if line and not _is_runtime_frame(line):
            return line[:240]

    return f"{engine}:{target}:unknown"


def compute_crash_id(engine: str, target: str, signature: str) -> str:
    """Compute deterministic crash_id = '<engine>_<target>_<16hex>'."""
    safe_engine = validate_target_name(engine)
    safe_target = validate_target_name(target)
    dedup_key = hashlib.sha256(
        f"{safe_engine}\0{safe_target}\0{signature}".encode("utf-8")
    ).hexdigest()[:16]
    prefix = f"{safe_engine}_{safe_target}"
    max_prefix = 128 - 1 - len(dedup_key)
    if len(prefix) > max_prefix:
        prefix = prefix[:max_prefix].rstrip("._-")
    return f"{prefix}_{dedup_key}"


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _atomic_write_text(dest: Path, text: str) -> None:
    _atomic_write_bytes(dest, text.encode("utf-8", errors="replace"))


def _tail_utf8_bytes(data: bytes, max_bytes: int = MAX_TRACE_TAIL_BYTES) -> str:
    if not data or max_bytes <= 0:
        return ""
    if len(data) <= max_bytes:
        return data.decode("utf-8", errors="replace")
    tail = data[-max_bytes:]
    start = 0
    while start < len(tail) and (tail[start] & 0xC0) == 0x80:
        start += 1
    return tail[start:].decode("utf-8", errors="replace")


class CrashVault:
    """Thread-safe local storage and deduplication for fuzzer crashes."""

    def __init__(self, crashes_dir: Path | str) -> None:
        self.crashes_dir = Path(crashes_dir)
        self._lock = threading.Lock()

    def _safe_crash_dir(self, crash_id: str) -> Path | None:
        try:
            safe_id = validate_target_name(crash_id)
        except ConfigError:
            return None
        base_resolved = self.crashes_dir.resolve()
        candidate = self.crashes_dir / safe_id
        if candidate.is_symlink():
            return None
        try:
            resolved = candidate.resolve()
        except OSError:
            return None
        if not resolved.is_relative_to(base_resolved) or resolved == base_resolved:
            return None
        return candidate

    @staticmethod
    def _record_from_dict(raw: dict[str, Any]) -> CrashRecord | None:
        try:
            return CrashRecord(
                crash_id=str(raw["crash_id"]),
                discovered_at=str(raw["discovered_at"]),
                last_seen_at=str(raw["last_seen_at"]),
                seen_count=int(raw["seen_count"]),
                engine=str(raw["engine"]),
                target=str(raw["target"]),
                target_sha=str(raw.get("target_sha", "")),
                ref_label=str(raw.get("ref_label", "")),
                signature=str(raw["signature"]),
                deterministic=bool(raw.get("deterministic", True)),
                build_flags=str(raw.get("build_flags", "")),
                repro_cmd=str(raw.get("repro_cmd", "")),
                input_sha256=str(raw.get("input_sha256", "")),
                input_size_bytes=int(raw.get("input_size_bytes", 0)),
            )
        except (KeyError, TypeError, ValueError):
            return None

    def record_crash(
        self,
        *,
        engine: str,
        target: str,
        target_sha: str,
        ref_label: str,
        trace_text: str,
        repro_bytes: bytes | None = None,
        ephyra_replay_text: str = "",
        deterministic: bool = True,
        build_flags: str = "",
        repro_cmd: str = "",
    ) -> tuple[CrashRecord, bool]:
        """Deduplicate, redact secrets, and persist a crash record. Returns (record, is_new)."""
        safe_engine = validate_target_name(engine)
        safe_target = validate_target_name(target)

        redacted_trace = redact_secrets(trace_text or "")
        redacted_repro_cmd = redact_secrets(repro_cmd or "")
        redacted_replay = redact_secrets(ephyra_replay_text or "")
        redacted_ref = redact_secrets(ref_label or "")
        redacted_flags = redact_secrets(build_flags or "")

        signature = redact_secrets(
            normalize_crash_signature(safe_engine, safe_target, redacted_trace)
        )
        crash_id = compute_crash_id(safe_engine, safe_target, signature)

        if repro_bytes is not None:
            input_sha256 = hashlib.sha256(repro_bytes).hexdigest()
            input_size_bytes = len(repro_bytes)
        elif redacted_replay:
            replay_bytes = redacted_replay.encode("utf-8")
            input_sha256 = hashlib.sha256(replay_bytes).hexdigest()
            input_size_bytes = len(replay_bytes)
        else:
            input_sha256 = ""
            input_size_bytes = 0

        now_iso = _utc_now_iso()

        with self._lock:
            self.crashes_dir.mkdir(parents=True, exist_ok=True)
            crash_dir = self.crashes_dir / crash_id
            meta_path = crash_dir / "metadata.json"

            if meta_path.is_file() and not meta_path.is_symlink():
                try:
                    existing_raw = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    existing_raw = None
                if isinstance(existing_raw, dict):
                    existing = self._record_from_dict(existing_raw)
                    if existing is not None:
                        updated = CrashRecord(
                            crash_id=existing.crash_id,
                            discovered_at=existing.discovered_at,
                            last_seen_at=now_iso,
                            seen_count=existing.seen_count + 1,
                            engine=existing.engine,
                            target=existing.target,
                            target_sha=existing.target_sha,
                            ref_label=existing.ref_label,
                            signature=existing.signature,
                            deterministic=existing.deterministic,
                            build_flags=existing.build_flags,
                            repro_cmd=existing.repro_cmd,
                            input_sha256=existing.input_sha256,
                            input_size_bytes=existing.input_size_bytes,
                        )
                        _atomic_write_text(
                            meta_path, json.dumps(asdict(updated), indent=2) + "\n"
                        )
                        return updated, False

            crash_dir.mkdir(parents=True, exist_ok=True)
            record = CrashRecord(
                crash_id=crash_id,
                discovered_at=now_iso,
                last_seen_at=now_iso,
                seen_count=1,
                engine=safe_engine,
                target=safe_target,
                target_sha=str(target_sha or ""),
                ref_label=redacted_ref,
                signature=signature,
                deterministic=bool(deterministic),
                build_flags=redacted_flags,
                repro_cmd=redacted_repro_cmd,
                input_sha256=input_sha256,
                input_size_bytes=input_size_bytes,
            )

            _atomic_write_text(crash_dir / "trace.txt", redacted_trace)
            if repro_bytes is not None:
                _atomic_write_bytes(crash_dir / "reproducer.bin", repro_bytes)
            elif redacted_replay:
                _atomic_write_text(crash_dir / "ephyra_replay.txt", redacted_replay)
            _atomic_write_text(meta_path, json.dumps(asdict(record), indent=2) + "\n")
            return record, True

    def list_crashes(self) -> list[CrashRecord]:
        """Return all stored crashes sorted newest discovered_at first."""
        records: list[CrashRecord] = []
        with self._lock:
            if not self.crashes_dir.is_dir():
                return records
            entries = list(self.crashes_dir.iterdir())
            for entry in entries:
                if entry.is_symlink() or not entry.is_dir():
                    continue
                meta_path = entry / "metadata.json"
                if not meta_path.is_file() or meta_path.is_symlink():
                    continue
                try:
                    raw = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(raw, dict):
                    rec = self._record_from_dict(raw)
                    if rec is not None:
                        records.append(rec)
        records.sort(key=lambda r: (r.discovered_at, r.crash_id), reverse=True)
        return records

    def get_crash(self, crash_id: str) -> dict[str, Any] | None:
        """Return crash metadata + trace_tail (+ base64_payload if <= 4096 bytes) or None."""
        with self._lock:
            crash_dir = self._safe_crash_dir(crash_id)
            if crash_dir is None or not crash_dir.is_dir():
                return None
            meta_path = crash_dir / "metadata.json"
            if not meta_path.is_file() or meta_path.is_symlink():
                return None
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
            if not isinstance(raw, dict):
                return None
            rec = self._record_from_dict(raw)
            if rec is None:
                return None

            trace_tail = ""
            trace_path = crash_dir / "trace.txt"
            if trace_path.is_file() and not trace_path.is_symlink():
                try:
                    trace_tail = _tail_utf8_bytes(trace_path.read_bytes(), MAX_TRACE_TAIL_BYTES)
                except OSError:
                    trace_tail = ""

            result = asdict(rec)
            result["trace_tail"] = trace_tail

            repro_path = crash_dir / "reproducer.bin"
            if (
                repro_path.is_file()
                and not repro_path.is_symlink()
                and rec.input_size_bytes <= MAX_BASE64_REPRO_BYTES
            ):
                try:
                    repro_data = repro_path.read_bytes()
                    if len(repro_data) <= MAX_BASE64_REPRO_BYTES:
                        result["base64_payload"] = base64.b64encode(repro_data).decode("ascii")
                except OSError:
                    pass
            return result

    def get_artifact_path(self, crash_id: str, filename: str) -> Path | None:
        """Return validated artifact Path inside crashes_dir or None."""
        if filename not in ALLOWED_CRASH_ARTIFACTS:
            return None
        crash_dir = self._safe_crash_dir(crash_id)
        if crash_dir is None or not crash_dir.is_dir():
            return None
        artifact = crash_dir / filename
        if artifact.is_symlink() or not artifact.is_file():
            return None
        try:
            base_resolved = self.crashes_dir.resolve()
            art_resolved = artifact.resolve()
        except OSError:
            return None
        if not art_resolved.is_relative_to(base_resolved):
            return None
        return artifact
