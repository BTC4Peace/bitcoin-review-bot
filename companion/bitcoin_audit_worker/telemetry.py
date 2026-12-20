"""Lightweight read-only CPU/system thermal, load, and memory telemetry recorder.

Reads Linux sysfs (/sys/class/hwmon, /sys/class/thermal) and /proc (/proc/loadavg,
/proc/meminfo) strictly read-only. Gracefully omits unavailable metrics on restricted
containers or non-Linux hosts without ever failing or affecting job execution.
"""

from __future__ import annotations

import datetime
import json
import logging
import math
import os
import re
import tempfile
import threading
import time
from collections import deque
from collections.abc import Mapping
from pathlib import Path
from typing import Any

logger = logging.getLogger("bitcoin_audit_worker.telemetry")

_PREFERRED_CPU_SENSORS: tuple[str, ...] = (
    "k10temp",
    "zenpower",
    "coretemp",
    "cpu_thermal",
    "acpitz",
)
_LABEL_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")
MAX_SENSORS_PER_RECORD = 16
DEFAULT_SAMPLE_INTERVAL_S = 60.0
DEFAULT_MAX_LINES = 5000
DEFAULT_TRIM_TO_LINES = 4000
MAX_TELEMETRY_LOAD_BYTES = 10 * 1024 * 1024
MAX_TELEMETRY_LINE_CHARS = 16 * 1024
_DEFAULT_HWMON_ROOT = Path("/sys/class/hwmon")
_DEFAULT_THERMAL_ROOT = Path("/sys/class/thermal")
_HOST_SENSOR_CACHE_TTL_S = 2.0
_HOST_SENSOR_SLOW_CACHE_TTL_S = 60.0
_SLOW_SENSOR_SCAN_THRESHOLD_S = 0.15
_HOST_SENSOR_CACHE_LOCK = threading.Lock()
_HOST_SENSOR_CACHE: (
    tuple[float, tuple[float | None, str, float | None, float | None, dict[str, float]]] | None
) = None


def _as_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    fval = float(val)
    if not math.isfinite(fval):
        return None
    return fval


def _utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_sensor_token(raw: str) -> str:
    cleaned = _LABEL_CLEAN_RE.sub("_", (raw or "").strip().lower()).strip("_")
    return cleaned[:32]


def _read_loadavg() -> tuple[float | None, float | None]:
    proc_path = Path("/proc/loadavg")
    if not proc_path.is_file():
        return None, None
    try:
        parts = proc_path.read_text(encoding="ascii", errors="replace").split()
        if len(parts) >= 2:
            l1 = _as_finite_float(float(parts[0]))
            l5 = _as_finite_float(float(parts[1]))
            if l1 is not None and l5 is not None:
                return round(l1, 2), round(l5, 2)
    except (OSError, ValueError):
        pass
    return None, None


def _read_meminfo_mb() -> tuple[float | None, float | None]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None, None
    total_kb = 0
    avail_kb: int | None = None
    free_kb = 0
    buffers_kb = 0
    cached_kb = 0
    try:
        with meminfo.open("r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        total_kb = int(parts[1])
                elif line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        avail_kb = int(parts[1])
                elif line.startswith("MemFree:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        free_kb = int(parts[1])
                elif line.startswith("Buffers:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        buffers_kb = int(parts[1])
                elif line.startswith("Cached:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        cached_kb = int(parts[1])
    except (OSError, ValueError):
        return None, None
    if total_kb <= 0:
        return None, None
    eff_avail = avail_kb if avail_kb is not None else (free_kb + buffers_kb + cached_kb)
    return round(total_kb / 1024.0, 1), round(max(0, eff_avail) / 1024.0, 1)


def _read_all_temp_sensors(
    *,
    hwmon_root: Path = _DEFAULT_HWMON_ROOT,
    thermal_root: Path = _DEFAULT_THERMAL_ROOT,
) -> tuple[float | None, str, float | None, float | None, dict[str, float]]:
    """Return (cpu_temp_c, cpu_sensor, nvme_temp_c, sys_max_temp_c, sensors_map)."""
    global _HOST_SENSOR_CACHE
    is_default_host = (hwmon_root == _DEFAULT_HWMON_ROOT) and (thermal_root == _DEFAULT_THERMAL_ROOT)
    if is_default_host:
        now = time.monotonic()
        with _HOST_SENSOR_CACHE_LOCK:
            cached = _HOST_SENSOR_CACHE
            if cached is not None and now < cached[0]:
                c_cpu, c_sensor, c_nvme, c_sys, c_map = cached[1]
                return c_cpu, c_sensor, c_nvme, c_sys, dict(c_map)

    scan_started = time.monotonic()
    sensors: dict[str, float] = {}
    cpu_candidates: list[tuple[float, str]] = []
    nvme_candidates: list[float] = []
    all_temps: list[float] = []

    if hwmon_root.is_dir():
        try:
            hwmon_dirs = sorted(hwmon_root.iterdir(), key=lambda p: p.name)
        except OSError:
            hwmon_dirs = []
        for hdir in hwmon_dirs:
            try:
                raw_name = (hdir / "name").read_text(encoding="ascii", errors="replace").strip()
            except OSError:
                raw_name = hdir.name
            base_name = _clean_sensor_token(raw_name) or _clean_sensor_token(hdir.name) or "hwmon"
            try:
                temp_files = sorted(hdir.glob("temp*_input"), key=lambda p: p.name)
            except OSError:
                continue
            for tf in temp_files:
                try:
                    raw_val = tf.read_text(encoding="ascii", errors="replace").strip()
                    val_c = round(int(raw_val) / 1000.0, 1)
                except (OSError, ValueError):
                    continue
                if not (0.0 < val_c <= 150.0):
                    continue
                prefix = tf.name[: -len("_input")]
                label_text = ""
                label_file = hdir / f"{prefix}_label"
                if label_file.is_file():
                    try:
                        label_text = _clean_sensor_token(
                            label_file.read_text(encoding="ascii", errors="replace")
                        )
                    except OSError:
                        label_text = ""
                key = f"{base_name}:{label_text}" if label_text else base_name
                if key in sensors and not label_text:
                    key = f"{base_name}:{prefix}"
                if len(sensors) < MAX_SENSORS_PER_RECORD or key in sensors:
                    sensors[key] = max(val_c, sensors.get(key, val_c))
                all_temps.append(val_c)
                if any(k in base_name for k in _PREFERRED_CPU_SENSORS):
                    cpu_candidates.append((val_c, base_name))
                if "nvme" in base_name:
                    nvme_candidates.append(val_c)

    if not all_temps and thermal_root.is_dir():
        try:
            tz_dirs = sorted(thermal_root.glob("thermal_zone*"), key=lambda p: p.name)
        except OSError:
            tz_dirs = []
        for zdir in tz_dirs:
            try:
                ztype = _clean_sensor_token(
                    (zdir / "type").read_text(encoding="ascii", errors="replace")
                ) or zdir.name.lower()
            except OSError:
                ztype = zdir.name.lower()
            try:
                raw_val = (zdir / "temp").read_text(encoding="ascii", errors="replace").strip()
                val_c = round(int(raw_val) / 1000.0, 1)
            except (OSError, ValueError):
                continue
            if not (0.0 < val_c <= 150.0):
                continue
            key = ztype if ztype not in sensors else f"{ztype}:{zdir.name}"
            if len(sensors) < MAX_SENSORS_PER_RECORD:
                sensors[key] = val_c
            all_temps.append(val_c)
            if any(k in ztype for k in _PREFERRED_CPU_SENSORS) or "cpu" in ztype or "x86_pkg" in ztype:
                cpu_candidates.append((val_c, ztype))

    if cpu_candidates:
        best_cpu = max(cpu_candidates, key=lambda item: item[0])
        cpu_temp_c: float | None = best_cpu[0]
        cpu_sensor = best_cpu[1]
    elif all_temps and sensors:
        best_key, best_val = max(sensors.items(), key=lambda kv: kv[1])
        cpu_temp_c = best_val
        cpu_sensor = best_key.split(":", 1)[0]
    else:
        cpu_temp_c = None
        cpu_sensor = ""

    nvme_temp_c = max(nvme_candidates) if nvme_candidates else None
    sys_max_temp_c = max(all_temps) if all_temps else None
    result = (cpu_temp_c, cpu_sensor, nvme_temp_c, sys_max_temp_c, sensors)
    if is_default_host:
        scan_elapsed = time.monotonic() - scan_started
        ttl = (
            _HOST_SENSOR_SLOW_CACHE_TTL_S
            if scan_elapsed >= _SLOW_SENSOR_SCAN_THRESHOLD_S
            else _HOST_SENSOR_CACHE_TTL_S
        )
        with _HOST_SENSOR_CACHE_LOCK:
            _HOST_SENSOR_CACHE = (
                time.monotonic() + ttl,
                (cpu_temp_c, cpu_sensor, nvme_temp_c, sys_max_temp_c, dict(sensors)),
            )
    return result


def read_system_snapshot(
    *,
    hwmon_root: Path = Path("/sys/class/hwmon"),
    thermal_root: Path = Path("/sys/class/thermal"),
) -> dict[str, Any]:
    """Read a best-effort non-failing snapshot of host temps, load average, and memory."""
    cpu_temp_c, cpu_sensor, nvme_temp_c, sys_max_temp_c, sensors = _read_all_temp_sensors(
        hwmon_root=hwmon_root,
        thermal_root=thermal_root,
    )
    load_1m, load_5m = _read_loadavg()
    mem_total_mb, mem_avail_mb = _read_meminfo_mb()
    return {
        "cpu_temp_c": cpu_temp_c,
        "cpu_sensor": cpu_sensor,
        "nvme_temp_c": nvme_temp_c,
        "sys_max_temp_c": sys_max_temp_c,
        "sensors": sensors,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "mem_total_mb": mem_total_mb,
        "mem_avail_mb": mem_avail_mb,
    }


def format_snapshot_inline(snapshot: Mapping[str, Any] | None) -> str:
    """Format a compact single-line telemetry fragment for existing log lines."""
    if not snapshot:
        return ""
    parts: list[str] = []
    cpu = _as_finite_float(snapshot.get("cpu_temp_c"))
    sensor = str(snapshot.get("cpu_sensor") or "")
    if cpu is not None:
        parts.append(f"cpu={cpu:.1f}C({sensor})" if sensor else f"cpu={cpu:.1f}C")
    nvme = _as_finite_float(snapshot.get("nvme_temp_c"))
    if nvme is not None:
        parts.append(f"nvme={nvme:.1f}C")
    sys_max = _as_finite_float(snapshot.get("sys_max_temp_c"))
    if sys_max is not None and (cpu is None or (sys_max - cpu) >= 0.5):
        parts.append(f"sys_max={sys_max:.1f}C")
    load_1m = _as_finite_float(snapshot.get("load_1m"))
    if load_1m is not None:
        parts.append(f"load={load_1m:.2f}")
    mem_avail_mb = _as_finite_float(snapshot.get("mem_avail_mb"))
    if mem_avail_mb is not None:
        parts.append(f"avail={mem_avail_mb / 1024.0:.1f}GB")
    return " ".join(parts)


def _aggregate_records(
    records: list[dict[str, Any]],
    *,
    include_by_phase: bool = True,
    max_phases: int = 20,
) -> dict[str, Any]:
    if not records:
        out: dict[str, Any] = {
            "samples_count": 0,
            "periodic_samples": 0,
            "window_start": "",
            "window_end": "",
            "sensor_readable": False,
            "peak_cpu_temp_c": None,
            "avg_cpu_temp_c": None,
            "peak_nvme_temp_c": None,
            "peak_sys_temp_c": None,
            "samples_above_85c": 0,
            "samples_above_90c": 0,
            "max_load_1m": None,
            "min_mem_avail_mb": None,
            "sensors_peak": {},
        }
        if include_by_phase:
            out["by_phase"] = {}
        return out

    cpu_vals: list[float] = []
    nvme_vals: list[float] = []
    sys_vals: list[float] = []
    load_vals: list[float] = []
    avail_vals: list[float] = []
    sensors_peak: dict[str, float] = {}
    periodic_samples = 0
    above_85 = 0
    above_90 = 0
    phase_buckets: dict[str, dict[str, Any]] = {}

    for rec in records:
        if rec.get("event") == "sample":
            periodic_samples += 1
        cpu_f = _as_finite_float(rec.get("cpu_temp_c"))
        if cpu_f is not None:
            cpu_vals.append(cpu_f)
            if cpu_f >= 85.0:
                above_85 += 1
            if cpu_f >= 90.0:
                above_90 += 1
        nvme_f = _as_finite_float(rec.get("nvme_temp_c"))
        if nvme_f is not None:
            nvme_vals.append(nvme_f)
        sys_f = _as_finite_float(rec.get("sys_max_temp_c"))
        if sys_f is not None:
            sys_vals.append(sys_f)
        load1_f = _as_finite_float(rec.get("load_1m"))
        if load1_f is not None:
            load_vals.append(load1_f)
        avail_f = _as_finite_float(rec.get("mem_avail_mb"))
        if avail_f is not None:
            avail_vals.append(avail_f)
        raw_sensors = rec.get("sensors")
        if isinstance(raw_sensors, Mapping):
            for sk, sv in raw_sensors.items():
                sv_f = _as_finite_float(sv)
                if sv_f is not None:
                    sk_s = str(sk)
                    if sk_s in sensors_peak:
                        if sv_f > sensors_peak[sk_s]:
                            sensors_peak[sk_s] = sv_f
                    elif len(sensors_peak) < MAX_SENSORS_PER_RECORD:
                        sensors_peak[sk_s] = sv_f

        if include_by_phase:
            phase = str(rec.get("phase") or "unknown")
            bucket = phase_buckets.get(phase)
            if bucket is None:
                bucket = {
                    "samples": 0,
                    "cpu_vals": [],
                    "nvme_vals": [],
                    "load_vals": [],
                    "avail_vals": [],
                    "above_85": 0,
                }
                phase_buckets[phase] = bucket
            bucket["samples"] += 1
            if cpu_f is not None:
                bucket["cpu_vals"].append(cpu_f)
                if cpu_f >= 85.0:
                    bucket["above_85"] += 1
            if nvme_f is not None:
                bucket["nvme_vals"].append(nvme_f)
            if load1_f is not None:
                bucket["load_vals"].append(load1_f)
            if avail_f is not None:
                bucket["avail_vals"].append(avail_f)

    summary: dict[str, Any] = {
        "samples_count": len(records),
        "periodic_samples": periodic_samples,
        "window_start": str(records[0].get("ts") or ""),
        "window_end": str(records[-1].get("ts") or ""),
        "sensor_readable": bool(cpu_vals or sys_vals or sensors_peak),
        "peak_cpu_temp_c": round(max(cpu_vals), 1) if cpu_vals else None,
        "avg_cpu_temp_c": round(sum(cpu_vals) / len(cpu_vals), 1) if cpu_vals else None,
        "peak_nvme_temp_c": round(max(nvme_vals), 1) if nvme_vals else None,
        "peak_sys_temp_c": round(max(sys_vals), 1) if sys_vals else None,
        "samples_above_85c": above_85,
        "samples_above_90c": above_90,
        "max_load_1m": round(max(load_vals), 2) if load_vals else None,
        "min_mem_avail_mb": round(min(avail_vals), 1) if avail_vals else None,
        "sensors_peak": {k: round(v, 1) for k, v in sorted(sensors_peak.items())},
    }

    if include_by_phase:
        by_phase: dict[str, dict[str, Any]] = {}
        ordered = sorted(
            phase_buckets.items(),
            key=lambda kv: (
                max(kv[1]["cpu_vals"]) if kv[1]["cpu_vals"] else -1.0,
                kv[1]["samples"],
            ),
            reverse=True,
        )[:max_phases]
        for phase_name, b in ordered:
            c_list = b["cpu_vals"]
            n_list = b["nvme_vals"]
            l_list = b["load_vals"]
            a_list = b["avail_vals"]
            by_phase[phase_name] = {
                "samples": int(b["samples"]),
                "peak_cpu_temp_c": round(max(c_list), 1) if c_list else None,
                "avg_cpu_temp_c": round(sum(c_list) / len(c_list), 1) if c_list else None,
                "peak_nvme_temp_c": round(max(n_list), 1) if n_list else None,
                "samples_above_85c": int(b["above_85"]),
                "max_load_1m": round(max(l_list), 2) if l_list else None,
                "min_mem_avail_mb": round(min(a_list), 1) if a_list else None,
            }
        summary["by_phase"] = by_phase

    return summary


class TelemetryRecorder:
    """Bounded rolling JSONL telemetry recorder with active-only periodic sampling."""

    def __init__(
        self,
        jsonl_path: Path,
        *,
        sample_interval_s: float = DEFAULT_SAMPLE_INTERVAL_S,
        max_lines: int = DEFAULT_MAX_LINES,
        trim_to_lines: int = DEFAULT_TRIM_TO_LINES,
    ) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.sample_interval_s = max(5.0, float(sample_interval_s))
        self.max_lines = max(100, int(max_lines))
        self.trim_to_lines = max(50, min(self.max_lines - 1, int(trim_to_lines)))

        self._lock = threading.Lock()
        self._records: deque[tuple[int, dict[str, Any]]] = deque(maxlen=self.max_lines)
        self._seq = 0
        self._disk_line_count = 0

        self._active = False
        self._active_phase = ""
        self._active_target = ""
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None

        self._load_existing()

    def _load_existing(self) -> None:
        try:
            if self.jsonl_path.is_symlink() or not self.jsonl_path.is_file():
                return
        except OSError:
            return
        loaded: deque[dict[str, Any]] = deque(maxlen=self.max_lines)
        line_count = 0
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.jsonl_path), flags)
        except OSError:
            return
        try:
            with os.fdopen(fd, "rb") as raw_fh:
                raw_fh.seek(0, os.SEEK_END)
                size = raw_fh.tell()
                if size > MAX_TELEMETRY_LOAD_BYTES:
                    raw_fh.seek(size - MAX_TELEMETRY_LOAD_BYTES)
                    # Discard partial first line after seeking into middle of file
                    raw_fh.readline()
                else:
                    raw_fh.seek(0)
                for raw_line in raw_fh:
                    if len(raw_line) > MAX_TELEMETRY_LINE_CHARS * 4:
                        continue
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if not text or len(text) > MAX_TELEMETRY_LINE_CHARS:
                        continue
                    line_count += 1
                    try:
                        obj = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(obj, dict):
                        loaded.append(obj)
        except OSError:
            return
        with self._lock:
            for item in loaded:
                self._seq += 1
                self._records.append((self._seq, item))
            self._disk_line_count = line_count

    def current_seq(self) -> int:
        with self._lock:
            return self._seq

    def _append_to_disk_locked(self, record: dict[str, Any]) -> None:
        try:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            if self.jsonl_path.is_symlink():
                logger.warning("Refusing telemetry write to symlink path: %s", self.jsonl_path)
                return
            line = json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n"
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.jsonl_path), flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(line)
            self._disk_line_count += 1
            if self._disk_line_count > self.max_lines:
                keep = list(self._records)[-self.trim_to_lines :]
                tmp_name = ""
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="w",
                        encoding="utf-8",
                        dir=str(self.jsonl_path.parent),
                        prefix=f".{self.jsonl_path.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as fh:
                        tmp_name = fh.name
                        for _, rec in keep:
                            fh.write(json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n")
                        fh.flush()
                        try:
                            os.fsync(fh.fileno())
                        except OSError:
                            pass
                    os.replace(tmp_name, self.jsonl_path)
                    self._disk_line_count = len(keep)
                except OSError:
                    if tmp_name:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                    raise
        except (OSError, ValueError) as exc:
            logger.debug("Telemetry write skipped (%s): %s", self.jsonl_path, exc)

    def record_sample(
        self,
        phase: str,
        *,
        target: str = "",
        event: str = "boundary",
    ) -> dict[str, Any]:
        """Capture one snapshot, append to rolling JSONL, and return the raw snapshot."""
        snap = read_system_snapshot()
        record: dict[str, Any] = {
            "ts": _utc_iso(),
            "event": str(event or "boundary"),
            "phase": str(phase or "unknown"),
            "target": str(target or ""),
            "cpu_temp_c": snap["cpu_temp_c"],
            "cpu_sensor": snap["cpu_sensor"],
            "nvme_temp_c": snap["nvme_temp_c"],
            "sys_max_temp_c": snap["sys_max_temp_c"],
            "sensors": snap["sensors"],
            "load_1m": snap["load_1m"],
            "mem_avail_mb": snap["mem_avail_mb"],
        }
        with self._lock:
            self._seq += 1
            self._records.append((self._seq, record))
            self._append_to_disk_locked(record)
        return snap

    def _sampler_loop(self, stop_evt: threading.Event) -> None:
        while not stop_evt.wait(timeout=self.sample_interval_s):
            with self._lock:
                if not self._active or stop_evt.is_set():
                    return
                phase = self._active_phase
                target = self._active_target
            try:
                self.record_sample(phase, target=target, event="sample")
            except Exception as exc:
                logger.debug("Periodic telemetry sample warning: %s", exc)

    def start_activity(self, phase: str, *, target: str = "") -> dict[str, Any]:
        """Mark workload active, record start boundary sample, and ensure periodic sampler runs."""
        with self._lock:
            self._active = True
            self._active_phase = str(phase or "active")
            self._active_target = str(target or "")
            if self._thread is None or not self._thread.is_alive():
                stop_evt = threading.Event()
                self._stop_event = stop_evt
                self._thread = threading.Thread(
                    target=self._sampler_loop,
                    args=(stop_evt,),
                    name="telemetry-sampler",
                    daemon=True,
                )
                self._thread.start()
        return self.record_sample(phase, target=target, event="start")

    def update_activity(
        self,
        phase: str,
        *,
        target: str = "",
        event: str = "step",
    ) -> dict[str, Any]:
        """Update current active phase/target and record a boundary sample."""
        with self._lock:
            self._active_phase = str(phase or self._active_phase or "active")
            self._active_target = str(target or "")
        return self.record_sample(phase, target=target, event=event)

    def stop_activity(
        self,
        *,
        phase: str = "",
        target: str = "",
        event: str = "end",
        record_final: bool = True,
    ) -> dict[str, Any] | None:
        """Stop periodic sampling cleanly (zero writes while idle) and optionally record final sample."""
        with self._lock:
            final_phase = str(phase or self._active_phase)
            final_target = str(target or self._active_target)
            self._active = False
            self._active_phase = ""
            self._active_target = ""
            stop_evt = self._stop_event
            self._stop_event = None
            if stop_evt is not None:
                stop_evt.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        if record_final and final_phase:
            return self.record_sample(final_phase, target=final_target, event=event)
        return None

    def shutdown(self) -> None:
        self.stop_activity(record_final=False)

    def recent_summary(self, *, max_phases: int = 20) -> dict[str, Any]:
        with self._lock:
            recs = [rec for _, rec in self._records]
        return _aggregate_records(recs, include_by_phase=True, max_phases=max_phases)

    def summarize_since(self, start_seq: int) -> dict[str, Any]:
        with self._lock:
            recs = [rec for seq, rec in self._records if seq > start_seq]
        return _aggregate_records(recs, include_by_phase=True, max_phases=20)

    def status_payload(self) -> dict[str, Any]:
        return {
            "current": read_system_snapshot(),
            "recent_summary": self.recent_summary(),
            "log_path": str(self.jsonl_path),
        }


__all__ = [
    "DEFAULT_MAX_LINES",
    "DEFAULT_SAMPLE_INTERVAL_S",
    "DEFAULT_TRIM_TO_LINES",
    "TelemetryRecorder",
    "format_snapshot_inline",
    "read_system_snapshot",
]
