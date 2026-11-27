"""TOML configuration loader, validator, and secret lookup."""

from __future__ import annotations

import math
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bitcoin_review_bot.credentials import (
    credential_manager_enabled,
    credential_target_name,
    lookup_credential_manager,
)

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOPIC_INVALID_RE = re.compile(r"[\s/?#]")
_DOS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")

_TOP_LEVEL_KEYS = frozenset({"repository", "ntfy", "pipeline", "backends"})
_REPO_KEYS = frozenset(
    {
        "owner_repo",
        "clone_dir",
        "work_dir",
        "clone_url",
        "queue_label",
        "reviewed_label",
        "help_wanted_label",
        "diff_exclude_paths",
        "max_diff_bytes",
        "max_draft_bytes",
        "github_token_env",
    }
)
_NTFY_KEYS = frozenset(
    {
        "url",
        "topic",
        "topic_env",
        "token_env",
        "socket_timeout_s",
        "reconnect_initial_s",
        "reconnect_max_s",
    }
)
_PIPELINE_KEYS = frozenset(
    {
        "audit_a",
        "audit_b",
        "judge",
        "fallback_on_failure",
        "max_rounds_src",
        "max_rounds_other",
        "synth_max_rounds_src",
        "synth_max_rounds_other",
        "audit_soft_timeout_s",
        "audit_hard_timeout_s",
        "judge_soft_timeout_s",
        "judge_hard_timeout_s",
        "max_comment_chars",
    }
)
_BACKEND_KEYS = frozenset(
    {
        "name",
        "kind",
        "model",
        "api_url",
        "api_key_env",
        "cli_path",
        "extra_args",
        "sandbox",
    }
)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


@dataclass(frozen=True, slots=True)
class RepositoryConfig:
    owner_repo: str
    clone_dir: Path
    work_dir: Path
    clone_url: str = ""
    queue_label: str = "needs-audit"
    reviewed_label: str = "audited"
    help_wanted_label: str = "help wanted"
    diff_exclude_paths: tuple[str, ...] = (":!src/qt/locale/*.ts",)
    max_diff_bytes: int = 200_000
    max_draft_bytes: int = 60_000
    github_token_env: str = "GH_TOKEN"


@dataclass(frozen=True, slots=True)
class NtfyConfig:
    url: str
    topic: str = ""
    topic_env: str = "NTFY_TOPIC"
    token_env: str = "NTFY_TOKEN"
    socket_timeout_s: float = 90.0
    reconnect_initial_s: float = 2.0
    reconnect_max_s: float = 120.0


@dataclass(frozen=True, slots=True)
class PipelineConfig:
    audit_a: str = "deepseek_api"
    audit_b: str = "agy_cli"
    judge: str = "agy_cli"
    fallback_on_failure: bool = True
    max_rounds_src: int = 16
    max_rounds_other: int = 10
    synth_max_rounds_src: int = 10
    synth_max_rounds_other: int = 8
    audit_soft_timeout_s: float = 330.0
    audit_hard_timeout_s: float = 420.0
    judge_soft_timeout_s: float = 240.0
    judge_hard_timeout_s: float = 300.0
    max_comment_chars: int = 65_000


@dataclass(frozen=True, slots=True)
class BackendConfig:
    name: str
    kind: str
    model: str = ""
    api_url: str = ""
    api_key_env: str = ""
    cli_path: str = ""
    extra_args: tuple[str, ...] = ()
    sandbox: bool = True


@dataclass(frozen=True, slots=True)
class BotConfig:
    repository: RepositoryConfig
    ntfy: NtfyConfig
    pipeline: PipelineConfig
    backends: dict[str, BackendConfig]


def _require_table(data: Mapping[str, Any], key: str, *, required: bool = True) -> dict[str, Any]:
    if key not in data:
        if required:
            raise ConfigError(f"Missing required [{key}] section.")
        return {}
    val = data[key]
    if not isinstance(val, dict):
        raise ConfigError(f"Section [{key}] must be a TOML table.")
    return val


def _check_unknown_keys(section: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = sorted(set(section.keys()) - allowed)
    if unknown:
        raise ConfigError(f"Unknown key(s) in [{label}]: {', '.join(unknown)}")


def _as_nonempty_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"{field_name} must be a non-empty string.")
    return val.strip()


def _as_str(val: Any, field_name: str) -> str:
    if not isinstance(val, str):
        raise ConfigError(f"{field_name} must be a string.")
    return val.strip()


def _as_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"{field_name} must be a boolean.")
    return val


def _as_positive_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"{field_name} must be an integer (not bool).")
    if val <= 0:
        raise ConfigError(f"{field_name} must be > 0 (got {val}).")
    return val


def _as_positive_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"{field_name} must be a number (not bool).")
    num = float(val)
    if not math.isfinite(num) or num <= 0:
        raise ConfigError(f"{field_name} must be a finite number > 0 (got {val}).")
    return num


def _as_str_tuple(val: Any, field_name: str, *, nonempty_items: bool = False) -> tuple[str, ...]:
    if not isinstance(val, list):
        raise ConfigError(f"{field_name} must be a list of strings.")
    items: list[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ConfigError(f"{field_name}[{idx}] must be a string.")
        if nonempty_items and not item.strip():
            raise ConfigError(f"{field_name}[{idx}] must be non-empty.")
        items.append(item)
    return tuple(items)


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


def _validate_url(
    val: Any,
    field_name: str,
    *,
    allowed_schemes: tuple[str, ...],
    allow_query_fragment: bool = True,
) -> str:
    raw = _as_nonempty_str(val, field_name)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ConfigError(f"{field_name} must not contain whitespace or control characters: {raw!r}")
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{field_name} is not a valid URL: {raw!r}") from exc
    if parsed.scheme.lower() not in allowed_schemes or not parsed.netloc or not hostname:
        schemes = "/".join(allowed_schemes)
        raise ConfigError(f"{field_name} must be a valid {schemes} URL with host: {raw!r}")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{field_name} port out of range (1..65535): {raw!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{field_name} must not embed userinfo credentials: {raw!r}")
    if not allow_query_fragment and ("?" in raw or "#" in raw or parsed.query or parsed.fragment):
        raise ConfigError(f"{field_name} must not contain query parameters or fragments: {raw!r}")
    return raw.rstrip("/")


def _validate_clone_url(val: Any, field_name: str) -> str:
    raw = _as_str(val, field_name)
    if not raw:
        return ""
    if raw.startswith("-") or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ConfigError(f"{field_name} must be a non-flag-like repository URL/path: {raw!r}")
    lowered = raw.lower()
    if _REMOTE_HELPER_PREFIX_RE.match(raw) or lowered.startswith(("ext:", "fd:")):
        raise ConfigError(f"{field_name} must not use git remote-helper transport: {raw!r}")
    if "://" in raw:
        if any(ch.isspace() for ch in raw):
            raise ConfigError(f"{field_name} URL must not contain whitespace: {raw!r}")
        try:
            parsed = urlsplit(raw)
            hostname = parsed.hostname
        except ValueError as exc:
            raise ConfigError(f"{field_name} is not a valid URL: {raw!r}") from exc
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "file", "ssh", "git"):
            raise ConfigError(f"{field_name} has unsupported scheme {parsed.scheme!r}: {raw!r}")
        if scheme != "file":
            if (
                not parsed.netloc
                or not hostname
                or parsed.netloc.startswith("-")
                or hostname.startswith("-")
            ):
                raise ConfigError(f"{field_name} must include a valid host: {raw!r}")
    elif not _DOS_DRIVE_RE.match(raw):
        first_sep = min(
            (idx for idx in (raw.find("/"), raw.find("\\")) if idx != -1),
            default=len(raw),
        )
        colon_idx = raw.find(":")
        if colon_idx != -1 and colon_idx < first_sep:
            if any(ch.isspace() for ch in raw):
                raise ConfigError(f"{field_name} URL must not contain whitespace: {raw!r}")
            target = raw[:colon_idx]
            path_part = raw[colon_idx + 1 :]
            if not target or not path_part:
                raise ConfigError(f"{field_name} is not a valid SCP-style repository URL: {raw!r}")
            if "@" in target:
                user, host = target.rsplit("@", 1)
                if not user or user.startswith("-") or not host or host.startswith("-"):
                    raise ConfigError(f"{field_name} is not a valid SCP-style repository URL: {raw!r}")
            elif target.startswith("-"):
                raise ConfigError(f"{field_name} is not a valid SCP-style repository URL: {raw!r}")
    return raw


def _resolve_path(val: Any, field_name: str, base_dir: Path) -> Path:
    raw = _as_nonempty_str(val, field_name)
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve()


def resolve_secret(
    env_name: str,
    *,
    environ: Mapping[str, str] | None = None,
    required: bool = False,
) -> str:
    """Resolve a secret from an environment variable, falling back to Windows Credential Manager."""
    if not isinstance(env_name, str):
        raise ConfigError("Secret environment variable name must be a string.")
    cleaned = env_name.strip()
    if not cleaned:
        if required:
            raise ConfigError("Secret environment variable name must not be empty.")
        return ""
    if not _ENV_VAR_RE.fullmatch(cleaned):
        raise ConfigError(f"Invalid secret environment variable name: {cleaned!r}")
    env_map = os.environ if environ is None else environ
    secret = env_map.get(cleaned, "").strip()
    used_cred_mgr = False
    if not secret and environ is None and credential_manager_enabled():
        used_cred_mgr = True
        secret = lookup_credential_manager(cleaned)
    if required and not secret:
        if used_cred_mgr:
            target = credential_target_name(cleaned)
            raise ConfigError(
                f"Required secret {cleaned!r} is not set in environment or "
                f"Windows Credential Manager (target {target!r})."
            )
        raise ConfigError(f"Required secret environment variable {cleaned!r} is not set or empty.")
    return secret


def _validate_ntfy_topic_value(topic: str, field_name: str = "ntfy.topic") -> str:
    cleaned = _as_nonempty_str(topic, field_name)
    if (
        _TOPIC_INVALID_RE.search(cleaned)
        or "\\" in cleaned
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
        or cleaned in (".", "..")
    ):
        raise ConfigError(
            f"{field_name} must be a valid single path segment without whitespace, "
            f"control characters, '/', '\\', '?', or '#': {cleaned!r}"
        )
    return cleaned


def resolve_ntfy_topic(
    cfg: NtfyConfig,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve and validate the ntfy topic from config, environment, or Windows Credential Manager."""
    if cfg.topic:
        return _validate_ntfy_topic_value(cfg.topic, "ntfy.topic")
    if cfg.topic_env:
        resolved = resolve_secret(cfg.topic_env, environ=environ, required=True)
        return _validate_ntfy_topic_value(resolved, f"ntfy topic ({cfg.topic_env})")
    raise ConfigError("Missing required ntfy.topic_env (or ntfy.topic).")


def load_config(path: Path) -> BotConfig:
    """Load and validate BotConfig from a TOML file."""
    config_path = Path(path)
    try:
        with config_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except OSError as exc:
        raise ConfigError(f"Unable to read config file {config_path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {config_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError("Config root must be a TOML table.")
    unknown_top = sorted(set(raw.keys()) - _TOP_LEVEL_KEYS)
    if unknown_top:
        raise ConfigError(f"Unknown top-level section(s): {', '.join(unknown_top)}")

    base_dir = config_path.resolve().parent

    repo_tbl = _require_table(raw, "repository", required=True)
    ntfy_tbl = _require_table(raw, "ntfy", required=True)
    pipe_tbl = _require_table(raw, "pipeline", required=False)
    backends_tbl = _require_table(raw, "backends", required=True)

    _check_unknown_keys(repo_tbl, _REPO_KEYS, "repository")
    _check_unknown_keys(ntfy_tbl, _NTFY_KEYS, "ntfy")
    _check_unknown_keys(pipe_tbl, _PIPELINE_KEYS, "pipeline")

    # RepositoryConfig
    if "owner_repo" not in repo_tbl:
        raise ConfigError("Missing required repository.owner_repo.")
    owner_repo = _as_nonempty_str(repo_tbl["owner_repo"], "repository.owner_repo")
    if not _OWNER_REPO_RE.fullmatch(owner_repo):
        raise ConfigError(f"repository.owner_repo must be 'owner/repo', got {owner_repo!r}")
    owner, repo = owner_repo.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        raise ConfigError(f"repository.owner_repo must not use '.' or '..' segments, got {owner_repo!r}")

    if "clone_dir" not in repo_tbl:
        raise ConfigError("Missing required repository.clone_dir.")
    if "work_dir" not in repo_tbl:
        raise ConfigError("Missing required repository.work_dir.")
    clone_dir = _resolve_path(repo_tbl["clone_dir"], "repository.clone_dir", base_dir)
    work_dir = _resolve_path(repo_tbl["work_dir"], "repository.work_dir", base_dir)
    if work_dir == clone_dir or work_dir.is_relative_to(clone_dir):
        raise ConfigError(
            f"repository.work_dir ({work_dir}) must be strictly outside repository.clone_dir ({clone_dir})."
        )
    if clone_dir.is_relative_to(work_dir):
        raise ConfigError(
            f"repository.clone_dir ({clone_dir}) must be strictly outside repository.work_dir ({work_dir})."
        )

    raw_clone_url = (
        _validate_clone_url(repo_tbl["clone_url"], "repository.clone_url")
        if "clone_url" in repo_tbl
        else ""
    )
    clone_url = raw_clone_url or f"https://github.com/{owner_repo}.git"

    queue_label = _as_nonempty_str(repo_tbl.get("queue_label", "needs-audit"), "repository.queue_label")
    reviewed_label = _as_nonempty_str(repo_tbl.get("reviewed_label", "audited"), "repository.reviewed_label")
    help_wanted_label = _as_nonempty_str(
        repo_tbl.get("help_wanted_label", "help wanted"),
        "repository.help_wanted_label",
    )
    if "diff_exclude_paths" in repo_tbl:
        diff_exclude_paths = _as_str_tuple(
            repo_tbl["diff_exclude_paths"],
            "repository.diff_exclude_paths",
            nonempty_items=True,
        )
    else:
        diff_exclude_paths = (":!src/qt/locale/*.ts",)

    max_diff_bytes = _as_positive_int(repo_tbl.get("max_diff_bytes", 200_000), "repository.max_diff_bytes")
    max_draft_bytes = _as_positive_int(repo_tbl.get("max_draft_bytes", 60_000), "repository.max_draft_bytes")
    github_token_env = _validate_env_name(
        repo_tbl.get("github_token_env", "GH_TOKEN"),
        "repository.github_token_env",
        allow_empty=False,
    )

    repository = RepositoryConfig(
        owner_repo=owner_repo,
        clone_dir=clone_dir,
        work_dir=work_dir,
        clone_url=clone_url,
        queue_label=queue_label,
        reviewed_label=reviewed_label,
        help_wanted_label=help_wanted_label,
        diff_exclude_paths=diff_exclude_paths,
        max_diff_bytes=max_diff_bytes,
        max_draft_bytes=max_draft_bytes,
        github_token_env=github_token_env,
    )

    # NtfyConfig
    if "url" not in ntfy_tbl:
        raise ConfigError("Missing required ntfy.url.")
    ntfy_url = _validate_url(
        ntfy_tbl["url"],
        "ntfy.url",
        allowed_schemes=("http", "https"),
        allow_query_fragment=False,
    )
    topic_env = _validate_env_name(ntfy_tbl.get("topic_env", "NTFY_TOPIC"), "ntfy.topic_env", allow_empty=True)
    if "topic" in ntfy_tbl:
        topic = _validate_ntfy_topic_value(ntfy_tbl["topic"], "ntfy.topic")
    else:
        topic = ""
    if not topic and not topic_env:
        raise ConfigError("Missing required ntfy.topic_env (or ntfy.topic).")
    token_env = _validate_env_name(ntfy_tbl.get("token_env", "NTFY_TOKEN"), "ntfy.token_env", allow_empty=True)
    socket_timeout_s = _as_positive_float(ntfy_tbl.get("socket_timeout_s", 90.0), "ntfy.socket_timeout_s")
    reconnect_initial_s = _as_positive_float(ntfy_tbl.get("reconnect_initial_s", 2.0), "ntfy.reconnect_initial_s")
    reconnect_max_s = _as_positive_float(ntfy_tbl.get("reconnect_max_s", 120.0), "ntfy.reconnect_max_s")
    if reconnect_max_s < reconnect_initial_s:
        raise ConfigError(
            f"ntfy.reconnect_max_s ({reconnect_max_s}) must be >= ntfy.reconnect_initial_s ({reconnect_initial_s})."
        )

    ntfy = NtfyConfig(
        url=ntfy_url,
        topic=topic,
        topic_env=topic_env,
        token_env=token_env,
        socket_timeout_s=socket_timeout_s,
        reconnect_initial_s=reconnect_initial_s,
        reconnect_max_s=reconnect_max_s,
    )

    # Backends
    backends: dict[str, BackendConfig] = {}
    for bname, bval in backends_tbl.items():
        if not isinstance(bname, str) or not bname.strip():
            raise ConfigError("Backend section name must be a non-empty string.")
        if not isinstance(bval, dict):
            raise ConfigError(f"[backends.{bname}] must be a TOML table.")
        _check_unknown_keys(bval, _BACKEND_KEYS, f"backends.{bname}")
        if "name" in bval:
            declared_name = _as_nonempty_str(bval["name"], f"backends.{bname}.name")
            if declared_name != bname:
                raise ConfigError(f"backends.{bname}.name ({declared_name!r}) must match section key {bname!r}.")
        if "kind" not in bval:
            raise ConfigError(f"Missing required backends.{bname}.kind.")
        kind = _as_nonempty_str(bval["kind"], f"backends.{bname}.kind")
        model = _as_str(bval.get("model", ""), f"backends.{bname}.model")
        raw_api_url = _as_str(bval.get("api_url", ""), f"backends.{bname}.api_url")
        api_url = (
            _validate_url(raw_api_url, f"backends.{bname}.api_url", allowed_schemes=("https",))
            if raw_api_url
            else ""
        )
        api_key_env = _validate_env_name(
            bval.get("api_key_env", ""),
            f"backends.{bname}.api_key_env",
            allow_empty=True,
        )
        cli_path = _as_str(bval.get("cli_path", ""), f"backends.{bname}.cli_path")
        extra_args = (
            _as_str_tuple(bval["extra_args"], f"backends.{bname}.extra_args")
            if "extra_args" in bval
            else ()
        )
        sandbox = _as_bool(bval.get("sandbox", True), f"backends.{bname}.sandbox")
        backends[bname] = BackendConfig(
            name=bname,
            kind=kind,
            model=model,
            api_url=api_url,
            api_key_env=api_key_env,
            cli_path=cli_path,
            extra_args=extra_args,
            sandbox=sandbox,
        )

    # PipelineConfig
    audit_a = _as_nonempty_str(pipe_tbl.get("audit_a", "deepseek_api"), "pipeline.audit_a")
    audit_b = _as_nonempty_str(pipe_tbl.get("audit_b", "agy_cli"), "pipeline.audit_b")
    judge = _as_nonempty_str(pipe_tbl.get("judge", "agy_cli"), "pipeline.judge")
    for role, target_backend in (("audit_a", audit_a), ("audit_b", audit_b), ("judge", judge)):
        if target_backend not in backends:
            raise ConfigError(
                f"pipeline.{role} references unknown backend {target_backend!r} (available: {sorted(backends)})."
            )

    fallback_on_failure = _as_bool(pipe_tbl.get("fallback_on_failure", True), "pipeline.fallback_on_failure")
    max_rounds_src = _as_positive_int(pipe_tbl.get("max_rounds_src", 16), "pipeline.max_rounds_src")
    max_rounds_other = _as_positive_int(pipe_tbl.get("max_rounds_other", 10), "pipeline.max_rounds_other")
    synth_max_rounds_src = _as_positive_int(
        pipe_tbl.get("synth_max_rounds_src", 10),
        "pipeline.synth_max_rounds_src",
    )
    synth_max_rounds_other = _as_positive_int(
        pipe_tbl.get("synth_max_rounds_other", 8),
        "pipeline.synth_max_rounds_other",
    )
    audit_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("audit_soft_timeout_s", 330.0),
        "pipeline.audit_soft_timeout_s",
    )
    audit_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("audit_hard_timeout_s", 420.0),
        "pipeline.audit_hard_timeout_s",
    )
    if audit_hard_timeout_s < audit_soft_timeout_s:
        raise ConfigError(
            f"pipeline.audit_hard_timeout_s ({audit_hard_timeout_s}) must be >= "
            f"pipeline.audit_soft_timeout_s ({audit_soft_timeout_s})."
        )
    judge_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("judge_soft_timeout_s", 240.0),
        "pipeline.judge_soft_timeout_s",
    )
    judge_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("judge_hard_timeout_s", 300.0),
        "pipeline.judge_hard_timeout_s",
    )
    if judge_hard_timeout_s < judge_soft_timeout_s:
        raise ConfigError(
            f"pipeline.judge_hard_timeout_s ({judge_hard_timeout_s}) must be >= "
            f"pipeline.judge_soft_timeout_s ({judge_soft_timeout_s})."
        )
    max_comment_chars = _as_positive_int(pipe_tbl.get("max_comment_chars", 65_000), "pipeline.max_comment_chars")

    pipeline = PipelineConfig(
        audit_a=audit_a,
        audit_b=audit_b,
        judge=judge,
        fallback_on_failure=fallback_on_failure,
        max_rounds_src=max_rounds_src,
        max_rounds_other=max_rounds_other,
        synth_max_rounds_src=synth_max_rounds_src,
        synth_max_rounds_other=synth_max_rounds_other,
        audit_soft_timeout_s=audit_soft_timeout_s,
        audit_hard_timeout_s=audit_hard_timeout_s,
        judge_soft_timeout_s=judge_soft_timeout_s,
        judge_hard_timeout_s=judge_hard_timeout_s,
        max_comment_chars=max_comment_chars,
    )

    return BotConfig(
        repository=repository,
        ntfy=ntfy,
        pipeline=pipeline,
        backends=backends,
    )
