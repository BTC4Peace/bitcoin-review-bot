"""Configuration loader, dataclass, validation helpers, and token resolution."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TARGET_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")
_DOCKER_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_LOCAL_HOSTNAME_SUFFIXES = (".startos", ".internal", ".local")

_ALLOWED_AUTH_MODES = frozenset({"bearer", "proxy"})
_ALLOWED_LLM_BACKENDS = frozenset({"deepseek_api", "openai_compat", "agy_cli"})

_TOP_LEVEL_SECTIONS = frozenset(
    {
        "target",
        "engines",
        "resources",
        "audit_worker",
        "server",
        "webhook",
        "llm",
        "paths",
    }
)

_SECTION_KEYS: dict[str, frozenset[str]] = {
    "target": frozenset(
        {
            "target_repo_url",
            "target_branch",
            "upstream_repo_url",
            "upstream_branch",
            "qa_assets_url",
            "poll_interval_s",
            "fork_tier_a_weight",
            "allow_local_repos",
        }
    ),
    "engines": frozenset(
        {
            "ephyra_enabled",
            "afl_enabled",
            "honggfuzz_enabled",
            "libfuzzer_enabled",
            "valgrind_replay_enabled",
            "slot_duration_s",
            "replay_interval_slots",
            "ephyra_tests_per_slot",
            "ephyra_failures_cap",
        }
    ),
    "resources": frozenset(
        {
            "fuzz_cores",
            "build_jobs",
            "link_jobs",
            "ccache_max_gb",
            "max_ram_gb",
            "min_host_free_ram_gb",
            "fuzz_rss_limit_mb",
        }
    ),
    "audit_worker": frozenset(
        {
            "audit_worker_url",
            "audit_worker_token_file",
            "audit_worker_token_env",
            "audit_worker_poll_s",
        }
    ),
    "server": frozenset(
        {
            "http_host",
            "http_port",
            "auth_mode",
            "api_token_file",
            "api_token_env",
            "gateway_ip",
        }
    ),
    "webhook": frozenset(
        {
            "webhook_url",
            "webhook_url_env",
            "webhook_timeout_s",
        }
    ),
    "llm": frozenset(
        {
            "llm_enabled",
            "llm_backend",
            "llm_model",
            "llm_api_url",
            "llm_api_key_env",
            "llm_agy_cli_path",
            "llm_max_rounds",
            "llm_max_usd",
            "llm_flat_rounds_stop",
            "llm_min_balance",
            "llm_min_quota_5h",
            "llm_min_quota_weekly",
            "llm_use_g1_credits",
            "llm_daily_schedule_enabled",
            "llm_daily_hour_utc",
        }
    ),
    "paths": frozenset(
        {
            "data_dir",
            "clone_dir",
            "worktrees_dir",
            "ccache_dir",
            "qa_assets_dir",
            "corpora_dir",
            "crashes_dir",
            "harnesses_dir",
            "coverage_dir",
            "work_dir",
            "tmp_dir",
            "ephyra_dir",
        }
    ),
}

_DATA_SUBPATH_ATTRS: tuple[tuple[str, str], ...] = (
    ("clone_dir", "clone"),
    ("worktrees_dir", "worktrees"),
    ("ccache_dir", "ccache"),
    ("qa_assets_dir", "qa-assets"),
    ("corpora_dir", "corpora"),
    ("crashes_dir", "crashes"),
    ("harnesses_dir", "harnesses"),
    ("coverage_dir", "coverage"),
    ("work_dir", "work"),
    ("tmp_dir", "tmp"),
)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


@dataclass(frozen=True, slots=True)
class FuzzerConfig:
    """Validated runtime configuration for bitcoin-fuzz-lab."""

    # [target]
    target_repo_url: str = ""
    target_branch: str = "master"
    upstream_repo_url: str = "https://github.com/bitcoin/bitcoin.git"
    upstream_branch: str = "master"
    qa_assets_url: str = "https://github.com/bitcoin-core/qa-assets.git"
    poll_interval_s: int = 3600
    fork_tier_a_weight: float = 0.60
    allow_local_repos: bool = False

    # [engines]
    ephyra_enabled: bool = True
    afl_enabled: bool = True
    honggfuzz_enabled: bool = True
    libfuzzer_enabled: bool = True
    valgrind_replay_enabled: bool = True
    slot_duration_s: int = 900
    replay_interval_slots: int = 4
    ephyra_tests_per_slot: int = 2000
    ephyra_failures_cap: int = 5

    # [resources]
    fuzz_cores: int = 2
    build_jobs: int = 4
    link_jobs: int = 2
    ccache_max_gb: int = 40
    max_ram_gb: int = 12
    min_host_free_ram_gb: int = 12
    fuzz_rss_limit_mb: int = 4096

    # [audit_worker]
    audit_worker_url: str = ""
    audit_worker_token_file: Path | None = None
    audit_worker_token_env: str = "AUDIT_WORKER_API_KEY"  # noqa: S105
    audit_worker_poll_s: float = 5.0

    # [server]
    http_host: str = "0.0.0.0"
    http_port: int = 8790
    auth_mode: str = "bearer"
    api_token_file: Path | None = None
    api_token_env: str = "FUZZ_LAB_API_KEY"  # noqa: S105
    gateway_ip: str = ""

    # [webhook]
    webhook_url: str = ""
    webhook_url_env: str = "FUZZ_LAB_WEBHOOK_URL"
    webhook_timeout_s: float = 10.0

    # [llm]
    llm_enabled: bool = False
    llm_backend: str = "deepseek_api"
    llm_model: str = "deepseek-reasoner"
    llm_api_url: str = "https://api.deepseek.com/chat/completions"
    llm_api_key_env: str = "DEEPSEEK_API_KEY"  # noqa: S105
    llm_agy_cli_path: str = "/usr/local/bin/agy"
    llm_max_rounds: int = 8
    llm_max_usd: float = 3.00
    llm_flat_rounds_stop: int = 2
    llm_min_balance: float = 1.00
    llm_min_quota_5h: float = 0.60
    llm_min_quota_weekly: float = 0.30
    llm_use_g1_credits: bool = False
    llm_daily_schedule_enabled: bool = False
    llm_daily_hour_utc: int = 4

    # [paths]
    data_dir: Path = Path("/data")
    clone_dir: Path = Path("/data/clone")
    worktrees_dir: Path = Path("/data/worktrees")
    ccache_dir: Path = Path("/data/ccache")
    qa_assets_dir: Path = Path("/data/qa-assets")
    corpora_dir: Path = Path("/data/corpora")
    crashes_dir: Path = Path("/data/crashes")
    harnesses_dir: Path = Path("/data/harnesses")
    coverage_dir: Path = Path("/data/coverage")
    work_dir: Path = Path("/data/work")
    tmp_dir: Path = Path("/data/tmp")
    ephyra_dir: Path = Path("/opt/ephyra")

    def __post_init__(self) -> None:
        if not isinstance(self.data_dir, Path):
            object.__setattr__(self, "data_dir", Path(self.data_dir))
        if not isinstance(self.ephyra_dir, Path):
            object.__setattr__(self, "ephyra_dir", Path(self.ephyra_dir))
        for attr, _ in _DATA_SUBPATH_ATTRS:
            val = getattr(self, attr)
            if not isinstance(val, Path):
                object.__setattr__(self, attr, Path(val))

        default_root = Path("/data")
        if self.data_dir != default_root:
            for attr, sub in _DATA_SUBPATH_ATTRS:
                if getattr(self, attr) == default_root / sub:
                    object.__setattr__(self, attr, self.data_dir / sub)


def _has_bad_chars(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)


def validate_repo_url(url: str, *, allow_local_repos: bool = False) -> str:
    """Validate a git repository URL against transport and injection rules."""
    if not isinstance(url, str) or not url:
        raise ConfigError("repo_url must be a non-empty string.")
    if _has_bad_chars(url):
        raise ConfigError(f"repo_url must not contain whitespace or control characters: {url!r}")
    if url.startswith("-"):
        raise ConfigError(f"repo_url must not start with '-': {url!r}")

    lowered = url.lower()
    if _REMOTE_HELPER_PREFIX_RE.match(url) or lowered.startswith(("ext:", "fd:")):
        raise ConfigError(f"repo_url must not use git remote-helper transport: {url!r}")
    if "://" not in url:
        raise ConfigError(f"repo_url must include an explicit URL scheme: {url!r}")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"repo_url is not a valid URL: {url!r}") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"repo_url must not embed userinfo credentials: {url!r}")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"repo_url port out of range (1..65535): {url!r}")

    scheme = parsed.scheme.lower()
    if scheme == "https":
        if (
            not parsed.netloc
            or not hostname
            or parsed.netloc.startswith("-")
            or hostname.startswith("-")
        ):
            raise ConfigError(f"https repo_url must include a valid host: {url!r}")
        return url

    if scheme == "file":
        if not allow_local_repos:
            raise ConfigError("file:// repository URLs are disabled.")
        if not parsed.path:
            raise ConfigError(f"file:// repo_url must include a path: {url!r}")
        if parsed.netloc and parsed.netloc.startswith("-"):
            raise ConfigError(f"Invalid file:// repo_url host: {url!r}")
        return url

    raise ConfigError(f"Unsupported repo_url scheme {parsed.scheme!r}: {url!r}")


def validate_sha(sha: str, label: str = "sha") -> str:
    """Validate a strict 40-character hexadecimal git commit SHA and return lowercase."""
    if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
        raise ConfigError(f"Invalid {label}: expected 40-hex commit SHA, got {sha!r}")
    return sha.lower()


def validate_branch_name(branch: str) -> str:
    """Validate a git branch name against option injection and invalid ref syntax."""
    if not isinstance(branch, str) or not branch:
        raise ConfigError("branch must be a non-empty string.")
    if branch.startswith("-"):
        raise ConfigError(f"branch must not start with '-': {branch!r}")
    if _has_bad_chars(branch):
        raise ConfigError(f"branch must not contain whitespace or control characters: {branch!r}")
    if ".." in branch or "@{" in branch or "\\" in branch:
        raise ConfigError(f"branch contains forbidden git ref sequence: {branch!r}")
    if branch in (".", "..") or branch.startswith("/") or branch.endswith("/") or "//" in branch:
        raise ConfigError(f"branch has invalid path structure: {branch!r}")
    if branch.endswith(".lock"):
        raise ConfigError(f"branch must not end with '.lock': {branch!r}")
    return branch


def validate_target_name(target: str) -> str:
    """Validate a fuzz target, crate, or crash identifier."""
    if (
        not isinstance(target, str)
        or not TARGET_NAME_RE.fullmatch(target)
        or target in (".", "..")
        or target.startswith("-")
    ):
        raise ConfigError(f"Invalid target identifier: {target!r}")
    return target


def validate_webhook_url(url: str) -> str:
    """Validate an HTTPS-only webhook URL with no userinfo or whitespace/control chars."""
    if not isinstance(url, str) or not url:
        raise ConfigError("webhook_url must be a non-empty string.")
    if _has_bad_chars(url):
        raise ConfigError(f"webhook_url must not contain whitespace or control characters: {url!r}")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"webhook_url is not a valid URL: {url!r}") from exc

    if parsed.scheme.lower() != "https":
        raise ConfigError(f"webhook_url must use https://: {url!r}")
    if (
        not parsed.netloc
        or not hostname
        or parsed.netloc.startswith("-")
        or hostname.startswith("-")
    ):
        raise ConfigError(f"webhook_url must include a valid host: {url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"webhook_url must not embed userinfo credentials: {url!r}")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"webhook_url port out of range (1..65535): {url!r}")
    return url


def _is_allowed_local_http_hostname(hostname: str) -> bool:
    lowered = hostname.lower()
    if lowered in ("localhost", "127.0.0.1", "::1", "bitcoin-audit-worker"):
        return True
    try:
        addr = ipaddress.ip_address(lowered)
    except ValueError:
        addr = None
    if addr is not None:
        if addr.is_unspecified or addr.is_multicast:
            return False
        return addr.is_loopback or addr.is_private or addr.is_link_local

    for suffix in _LOCAL_HOSTNAME_SUFFIXES:
        if lowered.endswith(suffix) and len(lowered) > len(suffix):
            prefix = lowered[: -len(suffix)]
            if prefix and not prefix.startswith(".") and not prefix.endswith("."):
                return True
    if "." not in hostname and _DOCKER_SERVICE_RE.fullmatch(hostname):
        return True
    return False


def validate_service_url(url: str, *, allow_local_http: bool = True) -> str:
    """Validate an internal or external service URL (HTTPS, or allowlisted local/bridge HTTP)."""
    if not isinstance(url, str) or not url:
        raise ConfigError("service_url must be a non-empty string.")
    if _has_bad_chars(url):
        raise ConfigError(f"service_url must not contain whitespace or control characters: {url!r}")
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"service_url is not a valid URL: {url!r}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ConfigError(f"service_url must use https:// or allowlisted http://: {url!r}")
    if (
        not parsed.netloc
        or not hostname
        or parsed.netloc.startswith("-")
        or hostname.startswith("-")
    ):
        raise ConfigError(f"service_url must include a valid host: {url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"service_url must not embed userinfo credentials: {url!r}")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"service_url port out of range (1..65535): {url!r}")
    if "?" in url or "#" in url or parsed.query or parsed.fragment:
        raise ConfigError(f"service_url must not contain query parameters or fragments: {url!r}")

    if scheme == "http":
        if not allow_local_http or not _is_allowed_local_http_hostname(hostname):
            raise ConfigError(
                f"service_url uses disallowed non-local HTTP host {hostname!r}: {url!r}"
            )
    return url.rstrip("/")


def load_auth_token(
    *,
    api_key: str = "",
    token_file: Path | str | None = None,
    env_var: str = "",
    environ: Mapping[str, str] | None = None,
) -> str:
    """Load an authentication token from explicit key, token file (plain or StartOS JSON), or env."""
    if isinstance(api_key, str) and api_key.strip():
        return api_key.strip()

    if token_file:
        path = Path(token_file)
        try:
            raw = path.read_text(encoding="utf-8").strip()
        except OSError:
            raw = ""
        if raw:
            if raw.startswith("{"):
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict):
                    val = parsed.get("apiKey", "")
                    if isinstance(val, str) and val.strip():
                        return val.strip()
            else:
                first_line = raw.splitlines()[0].strip()
                if first_line:
                    return first_line

    if isinstance(env_var, str) and env_var.strip():
        env_map = os.environ if environ is None else environ
        val = env_map.get(env_var.strip(), "")
        if isinstance(val, str) and val.strip():
            return val.strip()

    return ""


def _as_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str):
        raise ConfigError(f"{field_name} must be a string.")
    return val.strip()


def _as_nonempty_str(val: Any, field_name: str) -> str:
    cleaned = _as_str(val, field_name)
    if not cleaned:
        raise ConfigError(f"{field_name} must be a non-empty string.")
    return cleaned


def _as_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"{field_name} must be a boolean.")
    return val


def _as_int_range(val: Any, field_name: str, min_val: int, max_val: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"{field_name} must be an integer (not bool).")
    if val < min_val or val > max_val:
        raise ConfigError(f"{field_name} must be between {min_val} and {max_val} (got {val}).")
    return val


def _as_float_range(val: Any, field_name: str, min_val: float, max_val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"{field_name} must be a number (not bool).")
    num = float(val)
    if not math.isfinite(num) or num < min_val or num > max_val:
        raise ConfigError(
            f"{field_name} must be a finite number between {min_val} and {max_val} (got {val})."
        )
    return num


def _validate_env_name(val: Any, field_name: str, *, allow_empty: bool = False) -> str:
    name = _as_str(val, field_name)
    if not name:
        if allow_empty:
            return ""
        raise ConfigError(f"{field_name} must be a non-empty environment variable name.")
    if not _ENV_VAR_RE.fullmatch(name):
        raise ConfigError(
            f"{field_name} must be a valid environment variable name (not an inline secret): {name!r}"
        )
    return name


def _parse_env_bool(raw: str, env_name: str) -> bool:
    norm = raw.strip().lower()
    if norm in ("1", "true", "yes", "on"):
        return True
    if norm in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"Environment variable {env_name} must be a boolean (got {raw!r}).")


def _parse_env_int(raw: str, env_name: str) -> int:
    try:
        return int(raw.strip(), 10)
    except ValueError as exc:
        raise ConfigError(f"Environment variable {env_name} must be an integer (got {raw!r}).") from exc


def _parse_env_float(raw: str, env_name: str) -> float:
    try:
        num = float(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Environment variable {env_name} must be a number (got {raw!r}).") from exc
    if not math.isfinite(num):
        raise ConfigError(f"Environment variable {env_name} must be finite (got {raw!r}).")
    return num


def _resolve_path(val: Any, field_name: str, base_dir: Path) -> Path:
    raw = _as_nonempty_str(val, field_name)
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate


def _resolve_optional_path(val: Any, field_name: str, base_dir: Path) -> Path | None:
    raw = _as_str(val, field_name)
    if not raw:
        return None
    return _resolve_path(raw, field_name, base_dir)


def load_config(
    config_path: Path | str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> FuzzerConfig:
    """Load, overlay environment variables, and validate FuzzerConfig."""
    env_map = os.environ if environ is None else environ
    raw_toml: dict[str, Any] = {}
    base_dir = Path.cwd()

    if config_path is not None:
        cfg_path = Path(config_path)
        base_dir = cfg_path.resolve().parent
        try:
            with cfg_path.open("rb") as fh:
                loaded = tomllib.load(fh)
        except OSError as exc:
            raise ConfigError(f"Unable to read config file {cfg_path}: {exc}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Invalid TOML in {cfg_path}: {exc}") from exc

        if not isinstance(loaded, dict):
            raise ConfigError("Config root must be a TOML table.")
        unknown_sections = sorted(set(loaded.keys()) - _TOP_LEVEL_SECTIONS)
        if unknown_sections:
            raise ConfigError(f"Unknown top-level section(s): {', '.join(unknown_sections)}")
        raw_toml = loaded

    sections: dict[str, dict[str, Any]] = {}
    for sec in _TOP_LEVEL_SECTIONS:
        if sec not in raw_toml:
            sections[sec] = {}
            continue
        tbl = raw_toml[sec]
        if not isinstance(tbl, dict):
            raise ConfigError(f"Section [{sec}] must be a TOML table.")
        unknown_keys = sorted(set(tbl.keys()) - _SECTION_KEYS[sec])
        if unknown_keys:
            raise ConfigError(f"Unknown key(s) in [{sec}]: {', '.join(unknown_keys)}")
        sections[sec] = tbl

    defaults = FuzzerConfig()
    values: dict[str, Any] = {}

    # Seed from TOML with strict types
    t_tbl = sections["target"]
    values["target_repo_url"] = _as_str(
        t_tbl.get("target_repo_url", defaults.target_repo_url), "target.target_repo_url"
    )
    values["target_branch"] = _as_str(
        t_tbl.get("target_branch", defaults.target_branch), "target.target_branch"
    )
    values["upstream_repo_url"] = _as_str(
        t_tbl.get("upstream_repo_url", defaults.upstream_repo_url), "target.upstream_repo_url"
    )
    values["upstream_branch"] = _as_str(
        t_tbl.get("upstream_branch", defaults.upstream_branch), "target.upstream_branch"
    )
    values["qa_assets_url"] = _as_str(
        t_tbl.get("qa_assets_url", defaults.qa_assets_url), "target.qa_assets_url"
    )
    values["poll_interval_s"] = _as_int_range(
        t_tbl.get("poll_interval_s", defaults.poll_interval_s),
        "target.poll_interval_s",
        60,
        86400,
    )
    values["fork_tier_a_weight"] = _as_float_range(
        t_tbl.get("fork_tier_a_weight", defaults.fork_tier_a_weight),
        "target.fork_tier_a_weight",
        0.0,
        1.0,
    )
    values["allow_local_repos"] = _as_bool(
        t_tbl.get("allow_local_repos", defaults.allow_local_repos),
        "target.allow_local_repos",
    )

    e_tbl = sections["engines"]
    for bool_key in (
        "ephyra_enabled",
        "afl_enabled",
        "honggfuzz_enabled",
        "libfuzzer_enabled",
        "valgrind_replay_enabled",
    ):
        values[bool_key] = _as_bool(
            e_tbl.get(bool_key, getattr(defaults, bool_key)), f"engines.{bool_key}"
        )
    values["slot_duration_s"] = _as_int_range(
        e_tbl.get("slot_duration_s", defaults.slot_duration_s),
        "engines.slot_duration_s",
        15,
        7200,
    )
    values["replay_interval_slots"] = _as_int_range(
        e_tbl.get("replay_interval_slots", defaults.replay_interval_slots),
        "engines.replay_interval_slots",
        1,
        32,
    )
    values["ephyra_tests_per_slot"] = _as_int_range(
        e_tbl.get("ephyra_tests_per_slot", defaults.ephyra_tests_per_slot),
        "engines.ephyra_tests_per_slot",
        10,
        1_000_000,
    )
    values["ephyra_failures_cap"] = _as_int_range(
        e_tbl.get("ephyra_failures_cap", defaults.ephyra_failures_cap),
        "engines.ephyra_failures_cap",
        1,
        100,
    )

    r_tbl = sections["resources"]
    values["fuzz_cores"] = _as_int_range(
        r_tbl.get("fuzz_cores", defaults.fuzz_cores), "resources.fuzz_cores", 1, 32
    )
    values["build_jobs"] = _as_int_range(
        r_tbl.get("build_jobs", defaults.build_jobs), "resources.build_jobs", 1, 64
    )
    values["link_jobs"] = _as_int_range(
        r_tbl.get("link_jobs", defaults.link_jobs), "resources.link_jobs", 1, 16
    )
    values["ccache_max_gb"] = _as_int_range(
        r_tbl.get("ccache_max_gb", defaults.ccache_max_gb), "resources.ccache_max_gb", 5, 500
    )
    values["max_ram_gb"] = _as_int_range(
        r_tbl.get("max_ram_gb", defaults.max_ram_gb), "resources.max_ram_gb", 0, 512
    )
    values["min_host_free_ram_gb"] = _as_int_range(
        r_tbl.get("min_host_free_ram_gb", defaults.min_host_free_ram_gb),
        "resources.min_host_free_ram_gb",
        0,
        256,
    )
    values["fuzz_rss_limit_mb"] = _as_int_range(
        r_tbl.get("fuzz_rss_limit_mb", defaults.fuzz_rss_limit_mb),
        "resources.fuzz_rss_limit_mb",
        512,
        16384,
    )

    aw_tbl = sections["audit_worker"]
    values["audit_worker_url"] = _as_str(
        aw_tbl.get("audit_worker_url", defaults.audit_worker_url),
        "audit_worker.audit_worker_url",
    )
    values["audit_worker_token_file"] = (
        _resolve_optional_path(
            aw_tbl["audit_worker_token_file"],
            "audit_worker.audit_worker_token_file",
            base_dir,
        )
        if "audit_worker_token_file" in aw_tbl
        else defaults.audit_worker_token_file
    )
    values["audit_worker_token_env"] = _validate_env_name(
        aw_tbl.get("audit_worker_token_env", defaults.audit_worker_token_env),
        "audit_worker.audit_worker_token_env",
        allow_empty=True,
    )
    values["audit_worker_poll_s"] = _as_float_range(
        aw_tbl.get("audit_worker_poll_s", defaults.audit_worker_poll_s),
        "audit_worker.audit_worker_poll_s",
        1.0,
        60.0,
    )

    s_tbl = sections["server"]
    values["http_host"] = _as_nonempty_str(
        s_tbl.get("http_host", defaults.http_host), "server.http_host"
    )
    values["http_port"] = _as_int_range(
        s_tbl.get("http_port", defaults.http_port), "server.http_port", 1, 65535
    )
    values["auth_mode"] = _as_nonempty_str(
        s_tbl.get("auth_mode", defaults.auth_mode), "server.auth_mode"
    ).lower()
    values["api_token_file"] = (
        _resolve_optional_path(s_tbl["api_token_file"], "server.api_token_file", base_dir)
        if "api_token_file" in s_tbl
        else defaults.api_token_file
    )
    values["api_token_env"] = _validate_env_name(
        s_tbl.get("api_token_env", defaults.api_token_env),
        "server.api_token_env",
        allow_empty=True,
    )
    values["gateway_ip"] = _as_str(
        s_tbl.get("gateway_ip", defaults.gateway_ip), "server.gateway_ip"
    )

    w_tbl = sections["webhook"]
    values["webhook_url"] = _as_str(
        w_tbl.get("webhook_url", defaults.webhook_url), "webhook.webhook_url"
    )
    values["webhook_url_env"] = _validate_env_name(
        w_tbl.get("webhook_url_env", defaults.webhook_url_env),
        "webhook.webhook_url_env",
        allow_empty=True,
    )
    values["webhook_timeout_s"] = _as_float_range(
        w_tbl.get("webhook_timeout_s", defaults.webhook_timeout_s),
        "webhook.webhook_timeout_s",
        1.0,
        30.0,
    )

    l_tbl = sections["llm"]
    values["llm_enabled"] = _as_bool(
        l_tbl.get("llm_enabled", defaults.llm_enabled), "llm.llm_enabled"
    )
    values["llm_backend"] = _as_nonempty_str(
        l_tbl.get("llm_backend", defaults.llm_backend), "llm.llm_backend"
    ).lower()
    values["llm_model"] = _as_str(
        l_tbl.get("llm_model", defaults.llm_model), "llm.llm_model"
    )
    values["llm_api_url"] = _as_str(
        l_tbl.get("llm_api_url", defaults.llm_api_url), "llm.llm_api_url"
    )
    values["llm_api_key_env"] = _validate_env_name(
        l_tbl.get("llm_api_key_env", defaults.llm_api_key_env),
        "llm.llm_api_key_env",
        allow_empty=True,
    )
    values["llm_agy_cli_path"] = _as_str(
        l_tbl.get("llm_agy_cli_path", defaults.llm_agy_cli_path), "llm.llm_agy_cli_path"
    )
    values["llm_max_rounds"] = _as_int_range(
        l_tbl.get("llm_max_rounds", defaults.llm_max_rounds), "llm.llm_max_rounds", 1, 32
    )
    values["llm_max_usd"] = _as_float_range(
        l_tbl.get("llm_max_usd", defaults.llm_max_usd), "llm.llm_max_usd", 0.05, 100.0
    )
    values["llm_flat_rounds_stop"] = _as_int_range(
        l_tbl.get("llm_flat_rounds_stop", defaults.llm_flat_rounds_stop),
        "llm.llm_flat_rounds_stop",
        1,
        10,
    )
    values["llm_min_balance"] = _as_float_range(
        l_tbl.get("llm_min_balance", defaults.llm_min_balance),
        "llm.llm_min_balance",
        0.0,
        10000.0,
    )
    values["llm_min_quota_5h"] = _as_float_range(
        l_tbl.get("llm_min_quota_5h", defaults.llm_min_quota_5h),
        "llm.llm_min_quota_5h",
        0.0,
        1.0,
    )
    values["llm_min_quota_weekly"] = _as_float_range(
        l_tbl.get("llm_min_quota_weekly", defaults.llm_min_quota_weekly),
        "llm.llm_min_quota_weekly",
        0.0,
        1.0,
    )
    values["llm_use_g1_credits"] = _as_bool(
        l_tbl.get("llm_use_g1_credits", defaults.llm_use_g1_credits),
        "llm.llm_use_g1_credits",
    )
    values["llm_daily_schedule_enabled"] = _as_bool(
        l_tbl.get("llm_daily_schedule_enabled", defaults.llm_daily_schedule_enabled),
        "llm.llm_daily_schedule_enabled",
    )
    values["llm_daily_hour_utc"] = _as_int_range(
        l_tbl.get("llm_daily_hour_utc", defaults.llm_daily_hour_utc),
        "llm.llm_daily_hour_utc",
        0,
        23,
    )

    p_tbl = sections["paths"]
    for path_key in (
        "data_dir",
        "clone_dir",
        "worktrees_dir",
        "ccache_dir",
        "qa_assets_dir",
        "corpora_dir",
        "crashes_dir",
        "harnesses_dir",
        "coverage_dir",
        "work_dir",
        "tmp_dir",
        "ephyra_dir",
    ):
        if path_key in p_tbl:
            values[path_key] = _resolve_path(p_tbl[path_key], f"paths.{path_key}", base_dir)
        else:
            values[path_key] = getattr(defaults, path_key)

    # Environment variable overlays (FUZZ_LAB_*)
    str_env_overrides: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("target_repo_url", ("FUZZ_LAB_TARGET_REPO_URL",)),
        ("target_branch", ("FUZZ_LAB_TARGET_BRANCH",)),
        ("upstream_repo_url", ("FUZZ_LAB_UPSTREAM_REPO_URL",)),
        ("upstream_branch", ("FUZZ_LAB_UPSTREAM_BRANCH",)),
        ("qa_assets_url", ("FUZZ_LAB_QA_ASSETS_URL",)),
        ("audit_worker_url", ("FUZZ_LAB_AUDIT_WORKER_URL",)),
        ("audit_worker_token_env", ("FUZZ_LAB_AUDIT_WORKER_TOKEN_ENV",)),
        ("http_host", ("FUZZ_LAB_HOST", "FUZZ_LAB_HTTP_HOST")),
        ("auth_mode", ("FUZZ_LAB_AUTH_MODE",)),
        ("api_token_env", ("FUZZ_LAB_API_TOKEN_ENV",)),
        ("gateway_ip", ("STARTOS_GATEWAY_IP", "FUZZ_LAB_GATEWAY_IP")),
        ("webhook_url", ("FUZZ_LAB_WEBHOOK_URL",)),
        ("webhook_url_env", ("FUZZ_LAB_WEBHOOK_URL_ENV",)),
        ("llm_backend", ("FUZZ_LAB_LLM_BACKEND",)),
        ("llm_model", ("FUZZ_LAB_LLM_MODEL",)),
        ("llm_api_url", ("FUZZ_LAB_LLM_API_URL",)),
        ("llm_api_key_env", ("FUZZ_LAB_LLM_API_KEY_ENV",)),
        ("llm_agy_cli_path", ("FUZZ_LAB_LLM_AGY_CLI_PATH",)),
    )
    for field_name, env_names in str_env_overrides:
        for env_name in env_names:
            if env_name in env_map and env_map[env_name].strip() != "":
                raw_env = env_map[env_name].strip()
                if field_name in ("auth_mode", "llm_backend"):
                    raw_env = raw_env.lower()
                values[field_name] = raw_env
                break

    bool_env_overrides: tuple[tuple[str, str], ...] = (
        ("allow_local_repos", "FUZZ_LAB_ALLOW_LOCAL_REPOS"),
        ("ephyra_enabled", "FUZZ_LAB_EPHYRA_ENABLED"),
        ("afl_enabled", "FUZZ_LAB_AFL_ENABLED"),
        ("honggfuzz_enabled", "FUZZ_LAB_HONGGFUZZ_ENABLED"),
        ("libfuzzer_enabled", "FUZZ_LAB_LIBFUZZER_ENABLED"),
        ("valgrind_replay_enabled", "FUZZ_LAB_VALGRIND_REPLAY_ENABLED"),
        ("llm_enabled", "FUZZ_LAB_LLM_ENABLED"),
        ("llm_use_g1_credits", "FUZZ_LAB_LLM_USE_G1_CREDITS"),
        ("llm_daily_schedule_enabled", "FUZZ_LAB_LLM_DAILY_SCHEDULE_ENABLED"),
    )
    for field_name, env_name in bool_env_overrides:
        if env_name in env_map and env_map[env_name].strip() != "":
            values[field_name] = _parse_env_bool(env_map[env_name], env_name)

    int_env_overrides: tuple[tuple[str, tuple[str, ...], int, int], ...] = (
        ("poll_interval_s", ("FUZZ_LAB_POLL_INTERVAL_S",), 60, 86400),
        ("slot_duration_s", ("FUZZ_LAB_SLOT_DURATION_S",), 15, 7200),
        ("replay_interval_slots", ("FUZZ_LAB_REPLAY_INTERVAL_SLOTS",), 1, 32),
        ("ephyra_tests_per_slot", ("FUZZ_LAB_EPHYRA_TESTS_PER_SLOT",), 10, 1_000_000),
        ("ephyra_failures_cap", ("FUZZ_LAB_EPHYRA_FAILURES_CAP",), 1, 100),
        ("fuzz_cores", ("FUZZ_LAB_FUZZ_CORES",), 1, 32),
        ("build_jobs", ("FUZZ_LAB_BUILD_JOBS",), 1, 64),
        ("link_jobs", ("FUZZ_LAB_LINK_JOBS",), 1, 16),
        ("ccache_max_gb", ("FUZZ_LAB_CCACHE_MAX_GB",), 5, 500),
        ("max_ram_gb", ("FUZZ_LAB_MAX_RAM_GB",), 0, 512),
        ("min_host_free_ram_gb", ("FUZZ_LAB_MIN_HOST_FREE_RAM_GB",), 0, 256),
        ("fuzz_rss_limit_mb", ("FUZZ_LAB_FUZZ_RSS_LIMIT_MB",), 512, 16384),
        ("http_port", ("FUZZ_LAB_PORT", "FUZZ_LAB_HTTP_PORT"), 1, 65535),
        ("llm_max_rounds", ("FUZZ_LAB_LLM_MAX_ROUNDS",), 1, 32),
        ("llm_flat_rounds_stop", ("FUZZ_LAB_LLM_FLAT_ROUNDS_STOP",), 1, 10),
        ("llm_daily_hour_utc", ("FUZZ_LAB_LLM_DAILY_HOUR_UTC",), 0, 23),
    )
    for field_name, env_names, min_v, max_v in int_env_overrides:
        for env_name in env_names:
            if env_name in env_map and env_map[env_name].strip() != "":
                parsed_int = _parse_env_int(env_map[env_name], env_name)
                values[field_name] = _as_int_range(parsed_int, field_name, min_v, max_v)
                break

    float_env_overrides: tuple[tuple[str, str, float, float], ...] = (
        ("fork_tier_a_weight", "FUZZ_LAB_FORK_TIER_A_WEIGHT", 0.0, 1.0),
        ("audit_worker_poll_s", "FUZZ_LAB_AUDIT_WORKER_POLL_S", 1.0, 60.0),
        ("webhook_timeout_s", "FUZZ_LAB_WEBHOOK_TIMEOUT_S", 1.0, 30.0),
        ("llm_max_usd", "FUZZ_LAB_LLM_MAX_USD", 0.05, 100.0),
        ("llm_min_balance", "FUZZ_LAB_LLM_MIN_BALANCE", 0.0, 10000.0),
        ("llm_min_quota_5h", "FUZZ_LAB_LLM_MIN_QUOTA_5H", 0.0, 1.0),
        ("llm_min_quota_weekly", "FUZZ_LAB_LLM_MIN_QUOTA_WEEKLY", 0.0, 1.0),
    )
    for field_name, env_name, f_min_v, f_max_v in float_env_overrides:
        if env_name in env_map and env_map[env_name].strip() != "":
            parsed_flt = _parse_env_float(env_map[env_name], env_name)
            values[field_name] = _as_float_range(parsed_flt, field_name, f_min_v, f_max_v)

    opt_path_env_overrides: tuple[tuple[str, str], ...] = (
        ("audit_worker_token_file", "FUZZ_LAB_AUDIT_WORKER_TOKEN_FILE"),
        ("api_token_file", "FUZZ_LAB_API_TOKEN_FILE"),
    )
    for field_name, env_name in opt_path_env_overrides:
        if env_name in env_map and env_map[env_name].strip() != "":
            values[field_name] = _resolve_optional_path(env_map[env_name], env_name, base_dir)

    path_env_overrides: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("data_dir", ("FUZZ_LAB_DATA_DIR",)),
        ("clone_dir", ("FUZZ_LAB_CLONE_DIR",)),
        ("worktrees_dir", ("FUZZ_LAB_WORKTREES_DIR",)),
        ("ccache_dir", ("FUZZ_LAB_CCACHE_DIR",)),
        ("qa_assets_dir", ("FUZZ_LAB_QA_ASSETS_DIR",)),
        ("corpora_dir", ("FUZZ_LAB_CORPORA_DIR",)),
        ("crashes_dir", ("FUZZ_LAB_CRASHES_DIR",)),
        ("harnesses_dir", ("FUZZ_LAB_HARNESSES_DIR",)),
        ("coverage_dir", ("FUZZ_LAB_COVERAGE_DIR",)),
        ("work_dir", ("FUZZ_LAB_WORK_DIR",)),
        ("tmp_dir", ("FUZZ_LAB_TMP_DIR",)),
        ("ephyra_dir", ("FUZZ_LAB_EPHYRA_DIR", "EPHYRA_DIR")),
    )
    for field_name, env_names in path_env_overrides:
        for env_name in env_names:
            if env_name in env_map and env_map[env_name].strip() != "":
                values[field_name] = _resolve_path(env_map[env_name], env_name, base_dir)
                break

    # Webhook URL env fallback when unset
    values["webhook_url_env"] = _validate_env_name(
        values["webhook_url_env"], "webhook.webhook_url_env", allow_empty=True
    )
    if not values["webhook_url"]:
        for fallback_env in (values["webhook_url_env"], "FUZZ_WEBHOOK_URL"):
            if fallback_env and env_map.get(fallback_env, "").strip():
                values["webhook_url"] = env_map[fallback_env].strip()
                break

    # Cross-field & semantic validation after all overlays
    allow_local = values["allow_local_repos"]
    if values["target_repo_url"]:
        values["target_repo_url"] = validate_repo_url(
            values["target_repo_url"], allow_local_repos=allow_local
        )
    values["target_branch"] = validate_branch_name(values["target_branch"])
    if values["upstream_repo_url"]:
        values["upstream_repo_url"] = validate_repo_url(
            values["upstream_repo_url"], allow_local_repos=allow_local
        )
    values["upstream_branch"] = validate_branch_name(values["upstream_branch"])
    if values["qa_assets_url"]:
        values["qa_assets_url"] = validate_repo_url(
            values["qa_assets_url"], allow_local_repos=allow_local
        )

    if values["audit_worker_url"]:
        values["audit_worker_url"] = validate_service_url(
            values["audit_worker_url"], allow_local_http=True
        )
    values["audit_worker_token_env"] = _validate_env_name(
        values["audit_worker_token_env"], "audit_worker.audit_worker_token_env", allow_empty=True
    )

    if not values["http_host"]:
        raise ConfigError("server.http_host must be a non-empty string.")
    if values["auth_mode"] not in _ALLOWED_AUTH_MODES:
        raise ConfigError(
            f"server.auth_mode must be one of {sorted(_ALLOWED_AUTH_MODES)}, got {values['auth_mode']!r}"
        )
    values["api_token_env"] = _validate_env_name(
        values["api_token_env"], "server.api_token_env", allow_empty=True
    )
    if values["gateway_ip"]:
        try:
            ipaddress.ip_address(values["gateway_ip"])
        except ValueError as exc:
            raise ConfigError(f"server.gateway_ip is not a valid IP address: {values['gateway_ip']!r}") from exc

    if values["webhook_url"]:
        values["webhook_url"] = validate_webhook_url(values["webhook_url"])

    if values["llm_backend"] not in _ALLOWED_LLM_BACKENDS:
        raise ConfigError(
            f"llm.llm_backend must be one of {sorted(_ALLOWED_LLM_BACKENDS)}, got {values['llm_backend']!r}"
        )
    if values["llm_api_url"]:
        values["llm_api_url"] = validate_service_url(
            values["llm_api_url"], allow_local_http=False
        )
    values["llm_api_key_env"] = _validate_env_name(
        values["llm_api_key_env"], "llm.llm_api_key_env", allow_empty=True
    )

    return FuzzerConfig(**values)
