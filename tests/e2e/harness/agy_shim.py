"""Windows t64.exe PE wrapper (and POSIX executable) shim for `agy` CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .gh_shim import build_pe_shim

_AGY_MAIN_TEMPLATE = r'''
import json
import os
import re
import sys
import time
from pathlib import Path

CONFIG_PATH = Path(__CONFIG_PATH__)
LOG_PATH = Path(__LOG_PATH__)


def _extract_prompt(argv, stdin_text):
    for i, a in enumerate(argv):
        if a == "-p" and i + 1 < len(argv):
            val = argv[i + 1]
            return stdin_text if val == "-" else val
        if a.startswith("-p="):
            val = a.split("=", 1)[1]
            return stdin_text if val == "-" else val
        if a == "--prompt" and i + 1 < len(argv):
            val = argv[i + 1]
            return stdin_text if val == "-" else val
        if a.startswith("--prompt="):
            val = a.split("=", 1)[1]
            return stdin_text if val == "-" else val
    stripped = stdin_text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped.splitlines()[0])
            if isinstance(obj, dict) and obj.get("event") == "user":
                msg = obj.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    return msg["content"]
        except Exception:
            pass
    return stdin_text


def _has_cli_prompt(argv):
    for i, a in enumerate(argv):
        if a in ("-p", "--prompt") and i + 1 < len(argv) and argv[i + 1] != "-":
            return True
        if (a.startswith("-p=") or a.startswith("--prompt=")) and a.split("=", 1)[1] != "-":
            return True
    return False


def _acquire_lock(lock_path, timeout_s=30.0):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+b")
    try:
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + timeout_s
            while True:
                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out locking {lock_path}")
                    time.sleep(0.01)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        return fh
    except Exception:
        fh.close()
        raise


def _release_lock(fh):
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def main():
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:])
    cwd = os.getcwd()
    try:
        cwd_entries = sorted(os.listdir(cwd))
    except Exception:
        cwd_entries = []

    stdin_text = ""
    if not _has_cli_prompt(argv) and not sys.stdin.isatty():
        try:
            stdin_text = sys.stdin.read()
        except Exception:
            stdin_text = ""

    prompt_text = _extract_prompt(argv, stdin_text)
    staged_files = {}
    for _m in re.finditer(r'<([a-z0-9_]+)\s+staged_file="([^"]+)"\s+bytes="\d+"\s*/>', prompt_text):
        _tag, _fpath = _m.group(1), _m.group(2)
        try:
            staged_files[_tag] = Path(_fpath).read_text(encoding="utf-8", errors="replace")
        except Exception:
            pass
    env_snapshot = dict(os.environ)

    lock_path = LOG_PATH.with_suffix(".lock")
    lock_fh = _acquire_lock(lock_path)
    try:
        call_index = 0
        if LOG_PATH.is_file():
            call_index = len([ln for ln in LOG_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()])

        entry = {
            "call_index": call_index,
            "timestamp": time.time(),
            "argv": argv,
            "cwd": cwd,
            "cwd_entries": cwd_entries,
            "env": env_snapshot,
            "stdin": stdin_text,
            "prompt": prompt_text,
            "staged_files": staged_files,
        }
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    finally:
        _release_lock(lock_fh)

    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    rules = cfg.get("rules", [])
    default_rule = cfg.get("default", {})
    offset = int(cfg.get("offset", 0) or 0)
    rel_index = max(0, call_index - offset)

    selected = None
    # Check prompt-matching rules first, then sequential queue
    for rule in rules:
        needle = rule.get("if_prompt_contains")
        if needle and needle in prompt_text:
            selected = rule
            break

    if selected is None:
        seq = [r for r in rules if not r.get("if_prompt_contains")]
        if rel_index < len(seq):
            selected = seq[rel_index]
        elif seq:
            selected = seq[-1]
        else:
            selected = default_rule

    sleep_s = float(selected.get("sleep_s", 0.0) or 0.0)
    if sleep_s > 0:
        time.sleep(sleep_s)

    stderr_text = selected.get("stderr", "")
    if stderr_text:
        sys.stderr.write(stderr_text)
        sys.stderr.flush()

    exit_code = int(selected.get("exit_code", 0))
    if "raw_stdout" in selected and selected["raw_stdout"] is not None:
        sys.stdout.write(str(selected["raw_stdout"]))
        sys.stdout.flush()
        return exit_code

    response_text = selected.get(
        "response",
        "1. **Summary**\nReviewed via agy shim.\n\n"
        "2. **Consensus & Validation**\nNone.\n\n"
        "3. **Security, P2P & DoS**\nNone.\n\n"
        "4. **Concurrency & Locking**\nNone.\n\n"
        "5. **Code Quality & Test Coverage**\nLooks good.\n\n"
        "6. **Post-Merge Audit Verdict & Lines to Double-Check**\nLow risk.\n"
        "Triage: routine",
    )
    usage = selected.get(
        "usage",
        {
            "input_tokens": 1200,
            "cached_tokens": 300,
            "output_tokens": 250,
            "reasoning_tokens": 50,
            "total_tokens": 1500,
        },
    )
    envelope = {
        "status": selected.get("status", "success"),
        "response": response_text,
        "usage": usage,
        "stats": {
            "models": {
                selected.get("model", "gemini-neon"): {
                    "tokens": {
                        "input": usage.get("input_tokens", 1200),
                        "cached": usage.get("cached_tokens", 300),
                        "candidates": usage.get("output_tokens", 250),
                        "thoughts": usage.get("reasoning_tokens", 50),
                        "total": usage.get("total_tokens", 1500),
                    }
                }
            }
        },
    }
    sys.stdout.write(json.dumps(envelope))
    sys.stdout.flush()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
'''


class AgyShim:
    """Manages a compiled agy.exe (or POSIX agy script) with baked-in config/log paths."""

    def __init__(self, bin_dir: Path, state_dir: Path) -> None:
        self.bin_dir = Path(bin_dir).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.state_dir / "agy_shim_config.json"
        self.log_path = self.state_dir / "agy_shim_calls.jsonl"
        self._config: dict[str, Any] = {"offset": 0, "rules": [], "default": {}}
        self._write_config()
        source = (
            _AGY_MAIN_TEMPLATE.replace("__CONFIG_PATH__", repr(str(self.config_path)))
            .replace("__LOG_PATH__", repr(str(self.log_path)))
        )
        self.exe_path = build_pe_shim(self.bin_dir, "agy", source)

    def _write_config(self) -> None:
        self.config_path.write_text(json.dumps(self._config), encoding="utf-8")

    def set_rules(self, rules: list[dict[str, Any]], *, default: dict[str, Any] | None = None) -> None:
        offset = len(self.read_calls())
        self._config = {"offset": offset, "rules": list(rules), "default": dict(default or {})}
        self._write_config()

    def set_default(self, **kwargs: Any) -> None:
        self._config["default"] = dict(kwargs)
        self._write_config()

    def read_calls(self) -> list[dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def clear_calls(self) -> None:
        if self.log_path.is_file():
            self.log_path.unlink()
        self._config["offset"] = 0
        self._write_config()
