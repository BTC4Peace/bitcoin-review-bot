"""TOML configuration loader, validator, and secret lookup."""

from __future__ import annotations

import math
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bitcoin_review_bot.checklists import ChecklistLoadError, validate_checklists_dir
from bitcoin_review_bot.credentials import (
    credential_manager_enabled,
    credential_target_name,
    lookup_credential_manager,
)
from bitcoin_review_bot.fs_utils import is_symlink_or_reparse
from bitcoin_review_bot.http_client import is_allowed_local_http_host

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_REMOTE_HELPER_PREFIX_RE = re.compile(r"^[^/\\]*::")

_TOP_LEVEL_KEYS = frozenset({"repository", "pipeline", "backends", "direct_sync", "audit_worker", "webhook"})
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
_PIPELINE_KEYS = frozenset(
    {
        "audit_a",
        "audit_b",
        "judge",
        "checklist_auditor",
        "checklist_max_rounds",
        "checklist_soft_timeout_s",
        "checklist_hard_timeout_s",
        "checklists_dir",
        "challenger",
        "challenger_max_rounds",
        "challenger_soft_timeout_s",
        "challenger_hard_timeout_s",
        "challenger_reconcile_max_rounds",
        "test_auditor",
        "test_max_rounds",
        "conflict_resolver",
        "conflict_auditor",
        "conflict_audit_max_rounds",
        "conflict_audit_soft_timeout_s",
        "conflict_audit_hard_timeout_s",
        "conflict_audit_max_per_cycle",
        "fallback_on_failure",
        "max_rounds_src",
        "max_rounds_other",
        "synth_max_rounds_src",
        "synth_max_rounds_other",
        "audit_soft_timeout_s",
        "audit_hard_timeout_s",
        "judge_soft_timeout_s",
        "judge_hard_timeout_s",
        "test_soft_timeout_s",
        "test_hard_timeout_s",
        "max_comment_chars",
        "post_review_auditor",
        "post_review_max_rounds",
        "post_review_soft_timeout_s",
        "post_review_hard_timeout_s",
        "post_review_retain_reports",
        "repro_verifier",
        "repro_max_findings",
        "repro_max_retries",
        "repro_max_rounds",
        "repro_soft_timeout_s",
        "repro_hard_timeout_s",
        "repro_total_budget_s",
        "repro_single_run_timeout_s",
        "repro_reconcile_max_rounds",
        "active_breaker_enabled",
        "active_breaker",
        "active_breaker_max_probes",
        "active_breaker_high_risk_max_probes",
        "active_breaker_max_retries",
        "active_breaker_max_rounds",
        "active_breaker_soft_timeout_s",
        "active_breaker_hard_timeout_s",
        "active_breaker_total_budget_s",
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
        "check_credits",
        "min_balance",
        "min_quota_5h",
        "min_quota_weekly",
        "use_g1_credits",
    }
)
_DIRECT_SYNC_KEYS = frozenset(
    {
        "upstream_url",
        "upstream_branch",
        "target_repo",
        "target_base",
        "target_url",
        "fork_repo",
        "branch_prefix",
        "max_prs_per_run",
        "app_client_id",
        "app_private_key_path",
        "openssl_path",
        "review_target_prs",
        "trusted_authors",
        "trusted_author_associations",
        "max_reviews_per_day",
        "max_reviews_per_pr",
        "cleanup_fork_branches",
        "branch_retention_days",
        "auto_resolve_conflicts",
        "conflict_max_files",
        "conflict_max_hunks",
        "conflict_protected_paths",
    }
)
_ALLOWED_TRUSTED_AUTHOR_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
_AUDIT_WORKER_KEYS = frozenset(
    {
        "url",
        "token_file",
        "token_env",
        "timeout_s",
        "health_timeout_s",
        "fail_open",
        "max_static_bytes",
        "max_rag_bytes",
        "rag_top_k",
        "suites",
        "dynamic_enabled",
        "dynamic_timeout_s",
        "dynamic_queue_wait_timeout_s",
        "dynamic_poll_interval_s",
        "max_dynamic_bytes",
        "max_mutation_bytes",
        "max_coverage_bytes",
        "dynamic_suites",
    }
)
_WEBHOOK_KEYS = frozenset({"url", "url_env", "timeout_s", "post_review_url", "post_review_url_env"})
_ALLOWED_WORKER_SUITES = frozenset({"static", "rag"})
_ALLOWED_DYNAMIC_SUITES = frozenset(
    {
        "ctest_all",
        "unit_stress",
        "functional_all",
        "flake_stress",
        "fuzz_smoke",
        "draft_compile_check",
        "mutation_test",
        "tsan_verify",
        "clang_tidy",
        "nowallet_compile",
        "gcc_compile",
        "valgrind_fuzz",
        "fuzz_coverage",
        "bench_sanity",
        "lint_check",
    }
)
_DEFAULT_DYNAMIC_SUITES: tuple[str, ...] = (
    "ctest_all",
    "unit_stress",
    "functional_all",
    "flake_stress",
    "fuzz_smoke",
    "draft_compile_check",
    "mutation_test",
    "clang_tidy",
    "valgrind_fuzz",
    "fuzz_coverage",
    "lint_check",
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
    github_token_env: str = "GH_TOKEN"  # noqa: S105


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
    audit_soft_timeout_s: float = 600.0
    audit_hard_timeout_s: float = 780.0
    judge_soft_timeout_s: float = 480.0
    judge_hard_timeout_s: float = 660.0
    max_comment_chars: int = 65_000
    checklist_auditor: str = ""
    checklist_max_rounds: int = 12
    checklist_soft_timeout_s: float = 480.0
    checklist_hard_timeout_s: float = 660.0
    checklists_dir: Path | None = None
    challenger: str = ""
    challenger_max_rounds: int = 10
    challenger_soft_timeout_s: float = 480.0
    challenger_hard_timeout_s: float = 660.0
    challenger_reconcile_max_rounds: int = 6
    test_auditor: str = ""
    test_max_rounds: int = 8
    test_soft_timeout_s: float = 540.0
    test_hard_timeout_s: float = 720.0
    conflict_resolver: str = ""
    conflict_auditor: str = ""
    conflict_audit_max_rounds: int = 4
    conflict_audit_soft_timeout_s: float = 90.0
    conflict_audit_hard_timeout_s: float = 150.0
    conflict_audit_max_per_cycle: int = 3
    post_review_auditor: str = ""
    post_review_max_rounds: int = 6
    post_review_soft_timeout_s: float = 150.0
    post_review_hard_timeout_s: float = 210.0
    post_review_retain_reports: int = 100
    repro_verifier: str = ""
    repro_max_findings: int = 4
    repro_max_retries: int = 2
    repro_max_rounds: int = 6
    repro_soft_timeout_s: float = 450.0
    repro_hard_timeout_s: float = 630.0
    repro_total_budget_s: float = 2400.0
    repro_single_run_timeout_s: float = 180.0
    repro_reconcile_max_rounds: int = 4
    active_breaker_enabled: bool = True
    active_breaker: str = ""
    active_breaker_max_probes: int = 2
    active_breaker_high_risk_max_probes: int = 3
    active_breaker_max_retries: int = 1
    active_breaker_max_rounds: int = 12
    active_breaker_soft_timeout_s: float = 480.0
    active_breaker_hard_timeout_s: float = 660.0
    active_breaker_total_budget_s: float = 1800.0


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
    check_credits: bool = False
    min_balance: float = 0.0
    min_quota_5h: float = 0.0
    min_quota_weekly: float = 0.0
    use_g1_credits: bool = False


@dataclass(frozen=True, slots=True)
class DirectSyncConfig:
    target_repo: str
    app_client_id: str
    app_private_key_path: Path
    fork_repo: str
    upstream_url: str = "https://github.com/bitcoin/bitcoin.git"
    upstream_branch: str = "master"
    target_base: str = "master"
    target_url: str = ""
    branch_prefix: str = "mirror/pr-"
    max_prs_per_run: int = 3
    openssl_path: str = ""
    review_target_prs: bool = False
    trusted_authors: tuple[str, ...] = ()
    trusted_author_associations: tuple[str, ...] = ()
    max_reviews_per_day: int = 20
    max_reviews_per_pr: int = 5
    cleanup_fork_branches: bool = False
    branch_retention_days: int = 30
    auto_resolve_conflicts: bool = False
    conflict_max_files: int = 3
    conflict_max_hunks: int = 8
    conflict_protected_paths: tuple[str, ...] = (
        "src/consensus/",
        "src/script/",
        "src/validation.cpp",
    )


@dataclass(frozen=True, slots=True)
class AuditWorkerConfig:
    url: str = ""
    token_file: Path | None = None
    token_env: str = ""
    timeout_s: float = 120.0
    health_timeout_s: float = 10.0
    fail_open: bool = False
    max_static_bytes: int = 24_000
    max_rag_bytes: int = 16_000
    rag_top_k: int = 5
    suites: tuple[str, ...] = ("static", "rag")
    dynamic_enabled: bool = False
    dynamic_timeout_s: float = 3600.0
    dynamic_queue_wait_timeout_s: float = 14400.0
    dynamic_poll_interval_s: float = 5.0
    max_dynamic_bytes: int = 20_000
    max_mutation_bytes: int = 12_000
    max_coverage_bytes: int = 8_000
    dynamic_suites: tuple[str, ...] = _DEFAULT_DYNAMIC_SUITES


@dataclass(frozen=True, slots=True)
class WebhookConfig:
    url: str = ""
    url_env: str = "WEBHOOK_URL"
    timeout_s: float = 10.0
    post_review_url: str = ""
    post_review_url_env: str = ""


@dataclass(frozen=True, slots=True)
class BotConfig:
    repository: RepositoryConfig
    pipeline: PipelineConfig
    backends: dict[str, BackendConfig]
    direct_sync: DirectSyncConfig | None = None
    audit_worker: AuditWorkerConfig | None = None
    webhook: WebhookConfig | None = None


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


def _as_nonneg_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ConfigError(f"{field_name} must be an integer (not bool).")
    if val < 0:
        raise ConfigError(f"{field_name} must be >= 0 (got {val}).")
    return val


def _as_positive_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"{field_name} must be a number (not bool).")
    num = float(val)
    if not math.isfinite(num) or num <= 0:
        raise ConfigError(f"{field_name} must be a finite number > 0 (got {val}).")
    return num


def _as_nonneg_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"{field_name} must be a number (not bool).")
    num = float(val)
    if not math.isfinite(num) or num < 0:
        raise ConfigError(f"{field_name} must be a finite number >= 0 (got {val}).")
    return num


def _as_unit_fraction(val: Any, field_name: str) -> float:
    num = _as_nonneg_float(val, field_name)
    if num > 1.0:
        raise ConfigError(f"{field_name} must be between 0.0 and 1.0 (got {val}).")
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
            f"{field_name} must be a valid environment variable name "
            "(matching ^[A-Za-z_][A-Za-z0-9_]*$; do not put inline secrets in config)."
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
        raise ConfigError(f"{field_name} must not contain whitespace or control characters.")
    try:
        parsed = urlsplit(raw)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{field_name} is not a valid URL.") from exc
    if parsed.scheme.lower() not in allowed_schemes or not parsed.netloc or not hostname:
        schemes = "/".join(allowed_schemes)
        raise ConfigError(f"{field_name} must be a valid {schemes} URL with host.")
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError(f"{field_name} port out of range (1..65535).")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"{field_name} must not embed userinfo credentials.")
    if not allow_query_fragment and ("?" in raw or "#" in raw or parsed.query or parsed.fragment):
        raise ConfigError(f"{field_name} must not contain query parameters or fragments.")
    return raw.rstrip("/")


def _validate_clone_url(val: Any, field_name: str) -> str:
    raw = _as_str(val, field_name)
    if not raw:
        return ""
    if raw.startswith("-") or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ConfigError(f"{field_name} must be a non-flag-like repository URL/path.")
    lowered = raw.lower()
    if _REMOTE_HELPER_PREFIX_RE.match(raw) or lowered.startswith(("ext:", "fd:")):
        raise ConfigError(f"{field_name} must not use git remote-helper transport.")
    if "://" in raw:
        if any(ch.isspace() for ch in raw):
            raise ConfigError(f"{field_name} URL must not contain whitespace.")
        try:
            parsed = urlsplit(raw)
            hostname = parsed.hostname
        except ValueError as exc:
            raise ConfigError(f"{field_name} is not a valid URL.") from exc
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https", "file", "ssh", "git"):
            raise ConfigError(f"{field_name} has unsupported scheme {parsed.scheme!r}.")
        if scheme != "ssh" and (
            parsed.username is not None
            or parsed.password is not None
            or "@" in parsed.netloc
        ):
            raise ConfigError(f"{field_name} must not embed userinfo credentials.")
        if scheme == "ssh" and parsed.password is not None:
            raise ConfigError(f"{field_name} must not embed password credentials.")
        if scheme != "file":
            if (
                not parsed.netloc
                or not hostname
                or parsed.netloc.startswith("-")
                or hostname.startswith("-")
                or (parsed.username is not None and parsed.username.startswith("-"))
            ):
                raise ConfigError(f"{field_name} must include a valid host.")
    elif not _DOS_DRIVE_RE.match(raw):
        first_sep = min(
            (idx for idx in (raw.find("/"), raw.find("\\")) if idx != -1),
            default=len(raw),
        )
        colon_idx = raw.find(":")
        if colon_idx != -1 and colon_idx < first_sep:
            if any(ch.isspace() for ch in raw):
                raise ConfigError(f"{field_name} URL must not contain whitespace.")
            target = raw[:colon_idx]
            path_part = raw[colon_idx + 1 :]
            if not target or not path_part:
                raise ConfigError(f"{field_name} is not a valid SCP-style repository URL.")
            if "@" in target:
                user, host = target.rsplit("@", 1)
                if not user or user.startswith("-") or not host or host.startswith("-"):
                    raise ConfigError(f"{field_name} is not a valid SCP-style repository URL.")
            elif target.startswith("-"):
                raise ConfigError(f"{field_name} is not a valid SCP-style repository URL.")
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
        raise ConfigError(
            "Invalid secret environment variable name "
            "(must match ^[A-Za-z_][A-Za-z0-9_]*$; do not pass inline secrets)."
        )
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


def resolve_webhook_url(
    cfg: WebhookConfig | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve an optional webhook URL from WebhookConfig.url or its configured env var."""
    if cfg is not None and cfg.url.strip():
        return cfg.url.strip()
    env_name = cfg.url_env.strip() if cfg is not None else "WEBHOOK_URL"
    if not env_name:
        return ""
    return resolve_secret(env_name, environ=environ, required=False)


def resolve_post_review_webhook_url(
    cfg: WebhookConfig | None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Resolve an optional post-review webhook URL, falling back to the primary webhook URL."""
    if cfg is not None and cfg.post_review_url.strip():
        return cfg.post_review_url.strip()
    env_name = cfg.post_review_url_env.strip() if cfg is not None else ""
    if env_name:
        resolved = resolve_secret(env_name, environ=environ, required=False)
        if resolved:
            return resolved
    return resolve_webhook_url(cfg, environ=environ)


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
    pipe_tbl = _require_table(raw, "pipeline", required=False)
    backends_tbl = _require_table(raw, "backends", required=True)

    _check_unknown_keys(repo_tbl, _REPO_KEYS, "repository")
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
    reviewed_label = _as_str(repo_tbl.get("reviewed_label", "audited"), "repository.reviewed_label")
    if reviewed_label and queue_label.lower() == reviewed_label.lower():
        raise ConfigError(
            f"repository.queue_label ({queue_label!r}) and repository.reviewed_label "
            f"({reviewed_label!r}) must be distinct."
        )
    help_wanted_label = _as_str(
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
        min_balance = _as_nonneg_float(
            bval.get("min_balance", 0.0),
            f"backends.{bname}.min_balance",
        )
        min_quota_5h = _as_unit_fraction(
            bval.get("min_quota_5h", 0.0),
            f"backends.{bname}.min_quota_5h",
        )
        min_quota_weekly = _as_unit_fraction(
            bval.get("min_quota_weekly", 0.0),
            f"backends.{bname}.min_quota_weekly",
        )
        has_floor = min_balance > 0.0 or min_quota_5h > 0.0 or min_quota_weekly > 0.0
        check_credits = _as_bool(
            bval.get("check_credits", has_floor),
            f"backends.{bname}.check_credits",
        )
        use_g1_credits = _as_bool(
            bval.get("use_g1_credits", False),
            f"backends.{bname}.use_g1_credits",
        )
        backends[bname] = BackendConfig(
            name=bname,
            kind=kind,
            model=model,
            api_url=api_url,
            api_key_env=api_key_env,
            cli_path=cli_path,
            extra_args=extra_args,
            sandbox=sandbox,
            check_credits=check_credits,
            min_balance=min_balance,
            min_quota_5h=min_quota_5h,
            min_quota_weekly=min_quota_weekly,
            use_g1_credits=use_g1_credits,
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

    test_auditor = _as_str(pipe_tbl.get("test_auditor", ""), "pipeline.test_auditor")
    if test_auditor and test_auditor not in backends:
        raise ConfigError(
            f"pipeline.test_auditor references unknown backend {test_auditor!r} (available: {sorted(backends)})."
        )
    checklist_auditor = _as_str(pipe_tbl.get("checklist_auditor", ""), "pipeline.checklist_auditor")
    if checklist_auditor and checklist_auditor not in backends:
        raise ConfigError(
            f"pipeline.checklist_auditor references unknown backend {checklist_auditor!r} "
            f"(available: {sorted(backends)})."
        )
    checklist_max_rounds = _as_positive_int(
        pipe_tbl.get("checklist_max_rounds", 12),
        "pipeline.checklist_max_rounds",
    )
    checklist_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("checklist_soft_timeout_s", 480.0),
        "pipeline.checklist_soft_timeout_s",
    )
    checklist_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("checklist_hard_timeout_s", 660.0),
        "pipeline.checklist_hard_timeout_s",
    )
    if checklist_hard_timeout_s < checklist_soft_timeout_s:
        raise ConfigError(
            f"pipeline.checklist_hard_timeout_s ({checklist_hard_timeout_s}) must be >= "
            f"pipeline.checklist_soft_timeout_s ({checklist_soft_timeout_s})."
        )
    checklists_dir: Path | None = None
    if "checklists_dir" in pipe_tbl:
        raw_checklists_dir = _as_str(pipe_tbl["checklists_dir"], "pipeline.checklists_dir")
        if raw_checklists_dir:
            raw_candidate = Path(raw_checklists_dir).expanduser()
            if not raw_candidate.is_absolute():
                raw_candidate = base_dir / raw_candidate
            if is_symlink_or_reparse(raw_candidate):
                raise ConfigError("pipeline.checklists_dir must not be a symlink or reparse point.")
            try:
                resolved_checklists_dir = raw_candidate.resolve()
            except OSError as exc:
                reason = exc.strerror or type(exc).__name__
                raise ConfigError(f"Invalid pipeline.checklists_dir: {reason}") from exc
            if resolved_checklists_dir == clone_dir or resolved_checklists_dir.is_relative_to(clone_dir):
                raise ConfigError(
                    "pipeline.checklists_dir must be strictly outside repository.clone_dir."
                )
            try:
                validate_checklists_dir(raw_candidate)
            except ChecklistLoadError as exc:
                raise ConfigError(f"Invalid pipeline.checklists_dir: {exc}") from exc
            checklists_dir = resolved_checklists_dir

    challenger = _as_str(pipe_tbl.get("challenger", ""), "pipeline.challenger")
    if challenger and challenger not in backends:
        raise ConfigError(
            f"pipeline.challenger references unknown backend {challenger!r} (available: {sorted(backends)})."
        )
    challenger_max_rounds = _as_positive_int(
        pipe_tbl.get("challenger_max_rounds", 10),
        "pipeline.challenger_max_rounds",
    )
    challenger_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("challenger_soft_timeout_s", 480.0),
        "pipeline.challenger_soft_timeout_s",
    )
    challenger_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("challenger_hard_timeout_s", 660.0),
        "pipeline.challenger_hard_timeout_s",
    )
    if challenger_hard_timeout_s < challenger_soft_timeout_s:
        raise ConfigError(
            f"pipeline.challenger_hard_timeout_s ({challenger_hard_timeout_s}) must be >= "
            f"pipeline.challenger_soft_timeout_s ({challenger_soft_timeout_s})."
        )
    challenger_reconcile_max_rounds = _as_positive_int(
        pipe_tbl.get("challenger_reconcile_max_rounds", 6),
        "pipeline.challenger_reconcile_max_rounds",
    )
    conflict_resolver = _as_str(pipe_tbl.get("conflict_resolver", ""), "pipeline.conflict_resolver")
    if conflict_resolver and conflict_resolver not in backends:
        raise ConfigError(
            f"pipeline.conflict_resolver references unknown backend {conflict_resolver!r} (available: {sorted(backends)})."
        )
    conflict_auditor = _as_str(pipe_tbl.get("conflict_auditor", ""), "pipeline.conflict_auditor")
    if conflict_auditor and conflict_auditor not in backends:
        raise ConfigError(
            f"pipeline.conflict_auditor references unknown backend {conflict_auditor!r} (available: {sorted(backends)})."
        )
    conflict_audit_max_rounds = _as_positive_int(
        pipe_tbl.get("conflict_audit_max_rounds", 4),
        "pipeline.conflict_audit_max_rounds",
    )
    conflict_audit_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("conflict_audit_soft_timeout_s", 90.0),
        "pipeline.conflict_audit_soft_timeout_s",
    )
    conflict_audit_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("conflict_audit_hard_timeout_s", 150.0),
        "pipeline.conflict_audit_hard_timeout_s",
    )
    if conflict_audit_hard_timeout_s < conflict_audit_soft_timeout_s:
        raise ConfigError(
            f"pipeline.conflict_audit_hard_timeout_s ({conflict_audit_hard_timeout_s}) must be >= "
            f"pipeline.conflict_audit_soft_timeout_s ({conflict_audit_soft_timeout_s})."
        )
    conflict_audit_max_per_cycle = _as_positive_int(
        pipe_tbl.get("conflict_audit_max_per_cycle", 3),
        "pipeline.conflict_audit_max_per_cycle",
    )
    test_max_rounds = _as_positive_int(
        pipe_tbl.get("test_max_rounds", 8),
        "pipeline.test_max_rounds",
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
        pipe_tbl.get("audit_soft_timeout_s", 600.0),
        "pipeline.audit_soft_timeout_s",
    )
    audit_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("audit_hard_timeout_s", 780.0),
        "pipeline.audit_hard_timeout_s",
    )
    if audit_hard_timeout_s < audit_soft_timeout_s:
        raise ConfigError(
            f"pipeline.audit_hard_timeout_s ({audit_hard_timeout_s}) must be >= "
            f"pipeline.audit_soft_timeout_s ({audit_soft_timeout_s})."
        )
    judge_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("judge_soft_timeout_s", 480.0),
        "pipeline.judge_soft_timeout_s",
    )
    judge_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("judge_hard_timeout_s", 660.0),
        "pipeline.judge_hard_timeout_s",
    )
    if judge_hard_timeout_s < judge_soft_timeout_s:
        raise ConfigError(
            f"pipeline.judge_hard_timeout_s ({judge_hard_timeout_s}) must be >= "
            f"pipeline.judge_soft_timeout_s ({judge_soft_timeout_s})."
        )
    test_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("test_soft_timeout_s", 540.0),
        "pipeline.test_soft_timeout_s",
    )
    test_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("test_hard_timeout_s", 720.0),
        "pipeline.test_hard_timeout_s",
    )
    if test_hard_timeout_s < test_soft_timeout_s:
        raise ConfigError(
            f"pipeline.test_hard_timeout_s ({test_hard_timeout_s}) must be >= "
            f"pipeline.test_soft_timeout_s ({test_soft_timeout_s})."
        )
    max_comment_chars = _as_positive_int(pipe_tbl.get("max_comment_chars", 65_000), "pipeline.max_comment_chars")

    post_review_auditor = _as_str(pipe_tbl.get("post_review_auditor", ""), "pipeline.post_review_auditor")
    if post_review_auditor and post_review_auditor not in backends:
        raise ConfigError(
            f"pipeline.post_review_auditor references unknown backend {post_review_auditor!r} "
            f"(available: {sorted(backends)})."
        )
    post_review_max_rounds = _as_positive_int(
        pipe_tbl.get("post_review_max_rounds", 6),
        "pipeline.post_review_max_rounds",
    )
    post_review_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("post_review_soft_timeout_s", 150.0),
        "pipeline.post_review_soft_timeout_s",
    )
    post_review_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("post_review_hard_timeout_s", 210.0),
        "pipeline.post_review_hard_timeout_s",
    )
    if post_review_hard_timeout_s < post_review_soft_timeout_s:
        raise ConfigError(
            f"pipeline.post_review_hard_timeout_s ({post_review_hard_timeout_s}) must be >= "
            f"pipeline.post_review_soft_timeout_s ({post_review_soft_timeout_s})."
        )
    post_review_retain_reports = _as_positive_int(
        pipe_tbl.get("post_review_retain_reports", 100),
        "pipeline.post_review_retain_reports",
    )
    repro_verifier = _as_str(pipe_tbl.get("repro_verifier", ""), "pipeline.repro_verifier")
    if repro_verifier and repro_verifier not in backends:
        raise ConfigError(
            f"pipeline.repro_verifier references unknown backend {repro_verifier!r} "
            f"(available: {sorted(backends)})."
        )
    repro_max_findings = _as_positive_int(
        pipe_tbl.get("repro_max_findings", 4),
        "pipeline.repro_max_findings",
    )
    repro_max_retries = _as_nonneg_int(
        pipe_tbl.get("repro_max_retries", 2),
        "pipeline.repro_max_retries",
    )
    repro_max_rounds = _as_positive_int(
        pipe_tbl.get("repro_max_rounds", 6),
        "pipeline.repro_max_rounds",
    )
    repro_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("repro_soft_timeout_s", 450.0),
        "pipeline.repro_soft_timeout_s",
    )
    repro_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("repro_hard_timeout_s", 630.0),
        "pipeline.repro_hard_timeout_s",
    )
    if repro_hard_timeout_s < repro_soft_timeout_s:
        raise ConfigError(
            f"pipeline.repro_hard_timeout_s ({repro_hard_timeout_s}) must be >= "
            f"pipeline.repro_soft_timeout_s ({repro_soft_timeout_s})."
        )
    repro_total_budget_s = _as_positive_float(
        pipe_tbl.get("repro_total_budget_s", 2400.0),
        "pipeline.repro_total_budget_s",
    )
    repro_single_run_timeout_s = _as_positive_float(
        pipe_tbl.get("repro_single_run_timeout_s", 180.0),
        "pipeline.repro_single_run_timeout_s",
    )
    repro_reconcile_max_rounds = _as_positive_int(
        pipe_tbl.get("repro_reconcile_max_rounds", 4),
        "pipeline.repro_reconcile_max_rounds",
    )
    active_breaker_enabled = _as_bool(
        pipe_tbl.get("active_breaker_enabled", True),
        "pipeline.active_breaker_enabled",
    )
    active_breaker = _as_str(pipe_tbl.get("active_breaker", ""), "pipeline.active_breaker")
    if active_breaker and active_breaker not in backends:
        raise ConfigError(
            f"pipeline.active_breaker references unknown backend {active_breaker!r} "
            f"(available: {sorted(backends)})."
        )
    active_breaker_max_probes = _as_positive_int(
        pipe_tbl.get("active_breaker_max_probes", 2),
        "pipeline.active_breaker_max_probes",
    )
    active_breaker_high_risk_max_probes = _as_positive_int(
        pipe_tbl.get("active_breaker_high_risk_max_probes", max(3, active_breaker_max_probes)),
        "pipeline.active_breaker_high_risk_max_probes",
    )
    if active_breaker_high_risk_max_probes < active_breaker_max_probes:
        raise ConfigError(
            f"pipeline.active_breaker_high_risk_max_probes ({active_breaker_high_risk_max_probes}) "
            f"must be >= pipeline.active_breaker_max_probes ({active_breaker_max_probes})."
        )
    active_breaker_max_retries = _as_nonneg_int(
        pipe_tbl.get("active_breaker_max_retries", 1),
        "pipeline.active_breaker_max_retries",
    )
    active_breaker_max_rounds = _as_positive_int(
        pipe_tbl.get("active_breaker_max_rounds", 12),
        "pipeline.active_breaker_max_rounds",
    )
    active_breaker_soft_timeout_s = _as_positive_float(
        pipe_tbl.get("active_breaker_soft_timeout_s", 480.0),
        "pipeline.active_breaker_soft_timeout_s",
    )
    active_breaker_hard_timeout_s = _as_positive_float(
        pipe_tbl.get("active_breaker_hard_timeout_s", 660.0),
        "pipeline.active_breaker_hard_timeout_s",
    )
    if active_breaker_hard_timeout_s < active_breaker_soft_timeout_s:
        raise ConfigError(
            f"pipeline.active_breaker_hard_timeout_s ({active_breaker_hard_timeout_s}) must be >= "
            f"pipeline.active_breaker_soft_timeout_s ({active_breaker_soft_timeout_s})."
        )
    active_breaker_total_budget_s = _as_positive_float(
        pipe_tbl.get("active_breaker_total_budget_s", 1800.0),
        "pipeline.active_breaker_total_budget_s",
    )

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
        checklist_auditor=checklist_auditor,
        checklist_max_rounds=checklist_max_rounds,
        checklist_soft_timeout_s=checklist_soft_timeout_s,
        checklist_hard_timeout_s=checklist_hard_timeout_s,
        checklists_dir=checklists_dir,
        challenger=challenger,
        challenger_max_rounds=challenger_max_rounds,
        challenger_soft_timeout_s=challenger_soft_timeout_s,
        challenger_hard_timeout_s=challenger_hard_timeout_s,
        challenger_reconcile_max_rounds=challenger_reconcile_max_rounds,
        test_auditor=test_auditor,
        test_max_rounds=test_max_rounds,
        test_soft_timeout_s=test_soft_timeout_s,
        test_hard_timeout_s=test_hard_timeout_s,
        conflict_resolver=conflict_resolver,
        conflict_auditor=conflict_auditor,
        conflict_audit_max_rounds=conflict_audit_max_rounds,
        conflict_audit_soft_timeout_s=conflict_audit_soft_timeout_s,
        conflict_audit_hard_timeout_s=conflict_audit_hard_timeout_s,
        conflict_audit_max_per_cycle=conflict_audit_max_per_cycle,
        post_review_auditor=post_review_auditor,
        post_review_max_rounds=post_review_max_rounds,
        post_review_soft_timeout_s=post_review_soft_timeout_s,
        post_review_hard_timeout_s=post_review_hard_timeout_s,
        post_review_retain_reports=post_review_retain_reports,
        repro_verifier=repro_verifier,
        repro_max_findings=repro_max_findings,
        repro_max_retries=repro_max_retries,
        repro_max_rounds=repro_max_rounds,
        repro_soft_timeout_s=repro_soft_timeout_s,
        repro_hard_timeout_s=repro_hard_timeout_s,
        repro_total_budget_s=repro_total_budget_s,
        repro_single_run_timeout_s=repro_single_run_timeout_s,
        repro_reconcile_max_rounds=repro_reconcile_max_rounds,
        active_breaker_enabled=active_breaker_enabled,
        active_breaker=active_breaker,
        active_breaker_max_probes=active_breaker_max_probes,
        active_breaker_high_risk_max_probes=active_breaker_high_risk_max_probes,
        active_breaker_max_retries=active_breaker_max_retries,
        active_breaker_max_rounds=active_breaker_max_rounds,
        active_breaker_soft_timeout_s=active_breaker_soft_timeout_s,
        active_breaker_hard_timeout_s=active_breaker_hard_timeout_s,
        active_breaker_total_budget_s=active_breaker_total_budget_s,
    )

    direct_sync: DirectSyncConfig | None = None
    if "direct_sync" in raw:
        ds_tbl = _require_table(raw, "direct_sync", required=True)
        _check_unknown_keys(ds_tbl, _DIRECT_SYNC_KEYS, "direct_sync")

        if "target_repo" not in ds_tbl:
            raise ConfigError("Missing required direct_sync.target_repo.")
        target_repo = _as_nonempty_str(ds_tbl["target_repo"], "direct_sync.target_repo")
        if not _OWNER_REPO_RE.fullmatch(target_repo):
            raise ConfigError(f"direct_sync.target_repo must be 'owner/repo', got {target_repo!r}")
        t_owner, t_name = target_repo.split("/", 1)
        if t_owner in (".", "..") or t_name in (".", ".."):
            raise ConfigError(f"direct_sync.target_repo must not use '.' or '..' segments, got {target_repo!r}")

        fork_repo = _as_nonempty_str(ds_tbl.get("fork_repo", owner_repo), "direct_sync.fork_repo")
        if not _OWNER_REPO_RE.fullmatch(fork_repo):
            raise ConfigError(f"direct_sync.fork_repo must be 'owner/repo', got {fork_repo!r}")
        f_owner, f_name = fork_repo.split("/", 1)
        if f_owner in (".", "..") or f_name in (".", ".."):
            raise ConfigError(f"direct_sync.fork_repo must not use '.' or '..' segments, got {fork_repo!r}")

        if "app_client_id" not in ds_tbl:
            raise ConfigError("Missing required direct_sync.app_client_id.")
        app_client_id = _as_nonempty_str(ds_tbl["app_client_id"], "direct_sync.app_client_id")

        if "app_private_key_path" not in ds_tbl:
            raise ConfigError("Missing required direct_sync.app_private_key_path.")
        app_private_key_path = _resolve_path(
            ds_tbl["app_private_key_path"],
            "direct_sync.app_private_key_path",
            base_dir,
        )
        if app_private_key_path == clone_dir or app_private_key_path.is_relative_to(clone_dir):
            raise ConfigError(
                f"direct_sync.app_private_key_path ({app_private_key_path}) must be strictly outside "
                f"repository.clone_dir ({clone_dir})."
            )

        upstream_url = _validate_clone_url(
            ds_tbl.get("upstream_url", "https://github.com/bitcoin/bitcoin.git"),
            "direct_sync.upstream_url",
        ) or "https://github.com/bitcoin/bitcoin.git"

        upstream_branch = _as_nonempty_str(ds_tbl.get("upstream_branch", "master"), "direct_sync.upstream_branch")
        if upstream_branch.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in upstream_branch):
            raise ConfigError(f"direct_sync.upstream_branch is invalid: {upstream_branch!r}")

        target_base = _as_nonempty_str(ds_tbl.get("target_base", "master"), "direct_sync.target_base")
        if target_base.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in target_base):
            raise ConfigError(f"direct_sync.target_base is invalid: {target_base!r}")

        raw_target_url = (
            _validate_clone_url(ds_tbl["target_url"], "direct_sync.target_url")
            if "target_url" in ds_tbl
            else ""
        )
        target_url = raw_target_url or f"https://github.com/{target_repo}.git"

        branch_prefix = _as_nonempty_str(ds_tbl.get("branch_prefix", "mirror/pr-"), "direct_sync.branch_prefix")
        if branch_prefix.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in branch_prefix):
            raise ConfigError(f"direct_sync.branch_prefix is invalid: {branch_prefix!r}")

        max_prs_per_run = _as_positive_int(
            ds_tbl.get("max_prs_per_run", 3),
            "direct_sync.max_prs_per_run",
        )
        openssl_path = _as_str(ds_tbl.get("openssl_path", ""), "direct_sync.openssl_path")
        review_target_prs = _as_bool(
            ds_tbl.get("review_target_prs", False),
            "direct_sync.review_target_prs",
        )
        raw_trusted_authors = (
            _as_str_tuple(
                ds_tbl["trusted_authors"],
                "direct_sync.trusted_authors",
                nonempty_items=True,
            )
            if "trusted_authors" in ds_tbl
            else ()
        )
        trusted_authors_list: list[str] = []
        for author in raw_trusted_authors:
            cleaned_author = author.strip()
            if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned_author):
                raise ConfigError(f"direct_sync.trusted_authors contains invalid username: {author!r}")
            trusted_authors_list.append(cleaned_author)
        raw_trusted_assocs = (
            _as_str_tuple(
                ds_tbl["trusted_author_associations"],
                "direct_sync.trusted_author_associations",
                nonempty_items=True,
            )
            if "trusted_author_associations" in ds_tbl
            else ()
        )
        trusted_assocs_list: list[str] = []
        for assoc in raw_trusted_assocs:
            norm = assoc.strip().upper()
            if norm not in _ALLOWED_TRUSTED_AUTHOR_ASSOCIATIONS:
                raise ConfigError(
                    f"direct_sync.trusted_author_associations contains unsupported value {assoc!r} "
                    f"(allowed: {sorted(_ALLOWED_TRUSTED_AUTHOR_ASSOCIATIONS)})."
                )
            if norm not in trusted_assocs_list:
                trusted_assocs_list.append(norm)
        max_reviews_per_day = _as_positive_int(
            ds_tbl.get("max_reviews_per_day", 20),
            "direct_sync.max_reviews_per_day",
        )
        max_reviews_per_pr = _as_positive_int(
            ds_tbl.get("max_reviews_per_pr", 5),
            "direct_sync.max_reviews_per_pr",
        )
        cleanup_fork_branches = _as_bool(
            ds_tbl.get("cleanup_fork_branches", False),
            "direct_sync.cleanup_fork_branches",
        )
        branch_retention_days = _as_nonneg_int(
            ds_tbl.get("branch_retention_days", 30),
            "direct_sync.branch_retention_days",
        )
        if cleanup_fork_branches and fork_repo.lower() == target_repo.lower():
            raise ConfigError(
                "direct_sync.cleanup_fork_branches requires fork_repo to be a separate fork from target_repo."
            )
        auto_resolve_conflicts = _as_bool(
            ds_tbl.get("auto_resolve_conflicts", False),
            "direct_sync.auto_resolve_conflicts",
        )
        conflict_max_files = _as_positive_int(
            ds_tbl.get("conflict_max_files", 3),
            "direct_sync.conflict_max_files",
        )
        conflict_max_hunks = _as_positive_int(
            ds_tbl.get("conflict_max_hunks", 8),
            "direct_sync.conflict_max_hunks",
        )
        if "conflict_protected_paths" in ds_tbl:
            conflict_protected_paths = _as_str_tuple(
                ds_tbl["conflict_protected_paths"],
                "direct_sync.conflict_protected_paths",
                nonempty_items=True,
            )
        else:
            conflict_protected_paths = (
                "src/consensus/",
                "src/script/",
                "src/validation.cpp",
            )

        direct_sync = DirectSyncConfig(
            target_repo=target_repo,
            app_client_id=app_client_id,
            app_private_key_path=app_private_key_path,
            fork_repo=fork_repo,
            upstream_url=upstream_url,
            upstream_branch=upstream_branch,
            target_base=target_base,
            target_url=target_url,
            branch_prefix=branch_prefix,
            max_prs_per_run=max_prs_per_run,
            openssl_path=openssl_path,
            review_target_prs=review_target_prs,
            trusted_authors=tuple(trusted_authors_list),
            trusted_author_associations=tuple(trusted_assocs_list),
            max_reviews_per_day=max_reviews_per_day,
            max_reviews_per_pr=max_reviews_per_pr,
            cleanup_fork_branches=cleanup_fork_branches,
            branch_retention_days=branch_retention_days,
            auto_resolve_conflicts=auto_resolve_conflicts,
            conflict_max_files=conflict_max_files,
            conflict_max_hunks=conflict_max_hunks,
            conflict_protected_paths=conflict_protected_paths,
        )

    audit_worker: AuditWorkerConfig | None = None
    if "audit_worker" in raw:
        aw_tbl = _require_table(raw, "audit_worker", required=True)
        _check_unknown_keys(aw_tbl, _AUDIT_WORKER_KEYS, "audit_worker")

        raw_aw_url = _as_str(aw_tbl.get("url", ""), "audit_worker.url")
        if raw_aw_url:
            aw_url = _validate_url(
                raw_aw_url,
                "audit_worker.url",
                allowed_schemes=("https", "http"),
                allow_query_fragment=False,
            )
            parsed_aw = urlsplit(aw_url)
            if parsed_aw.scheme.lower() == "http" and not is_allowed_local_http_host(parsed_aw.hostname):
                raise ConfigError(
                    f"audit_worker.url uses non-local HTTP host {parsed_aw.hostname!r}; "
                    "only https:// or local/StartOS bridge http:// hosts are permitted."
                )
        else:
            aw_url = ""

        token_file: Path | None = None
        if "token_file" in aw_tbl:
            raw_token_file = _as_str(aw_tbl["token_file"], "audit_worker.token_file")
            if raw_token_file:
                token_file = _resolve_path(raw_token_file, "audit_worker.token_file", base_dir)
                if token_file == clone_dir or token_file.is_relative_to(clone_dir):
                    raise ConfigError(
                        f"audit_worker.token_file ({token_file}) must be strictly outside "
                        f"repository.clone_dir ({clone_dir})."
                    )

        token_env = _validate_env_name(
            aw_tbl.get("token_env", ""),
            "audit_worker.token_env",
            allow_empty=True,
        )
        aw_timeout_s = _as_positive_float(
            aw_tbl.get("timeout_s", 120.0),
            "audit_worker.timeout_s",
        )
        health_timeout_s = _as_positive_float(
            aw_tbl.get("health_timeout_s", 10.0),
            "audit_worker.health_timeout_s",
        )
        fail_open = _as_bool(
            aw_tbl.get("fail_open", False),
            "audit_worker.fail_open",
        )
        max_static_bytes = _as_positive_int(
            aw_tbl.get("max_static_bytes", 24_000),
            "audit_worker.max_static_bytes",
        )
        max_rag_bytes = _as_positive_int(
            aw_tbl.get("max_rag_bytes", 16_000),
            "audit_worker.max_rag_bytes",
        )
        rag_top_k = _as_positive_int(
            aw_tbl.get("rag_top_k", 5),
            "audit_worker.rag_top_k",
        )
        if not (1 <= rag_top_k <= 20):
            raise ConfigError(
                f"audit_worker.rag_top_k must be between 1 and 20 (got {rag_top_k})."
            )

        if "suites" in aw_tbl:
            raw_suites = _as_str_tuple(
                aw_tbl["suites"],
                "audit_worker.suites",
                nonempty_items=True,
            )
            suites_list: list[str] = []
            for idx, item in enumerate(raw_suites):
                norm = item.strip().lower()
                if norm not in _ALLOWED_WORKER_SUITES:
                    raise ConfigError(
                        f"audit_worker.suites[{idx}] unsupported value {item!r} "
                        f"(allowed: {sorted(_ALLOWED_WORKER_SUITES)})."
                    )
                if norm not in suites_list:
                    suites_list.append(norm)
            if not suites_list:
                raise ConfigError("audit_worker.suites must be a non-empty list.")
            suites = tuple(suites_list)
        else:
            suites = ("static", "rag")

        dynamic_enabled = _as_bool(
            aw_tbl.get("dynamic_enabled", False),
            "audit_worker.dynamic_enabled",
        )
        dynamic_timeout_s = _as_positive_float(
            aw_tbl.get("dynamic_timeout_s", 3600.0),
            "audit_worker.dynamic_timeout_s",
        )
        dynamic_queue_wait_timeout_s = _as_positive_float(
            aw_tbl.get("dynamic_queue_wait_timeout_s", 14400.0),
            "audit_worker.dynamic_queue_wait_timeout_s",
        )
        dynamic_poll_interval_s = _as_positive_float(
            aw_tbl.get("dynamic_poll_interval_s", 5.0),
            "audit_worker.dynamic_poll_interval_s",
        )
        max_dynamic_bytes = _as_positive_int(
            aw_tbl.get("max_dynamic_bytes", 20_000),
            "audit_worker.max_dynamic_bytes",
        )
        max_mutation_bytes = _as_positive_int(
            aw_tbl.get("max_mutation_bytes", 12_000),
            "audit_worker.max_mutation_bytes",
        )
        max_coverage_bytes = _as_positive_int(
            aw_tbl.get("max_coverage_bytes", 8_000),
            "audit_worker.max_coverage_bytes",
        )
        if "dynamic_suites" in aw_tbl:
            raw_dyn_suites = _as_str_tuple(
                aw_tbl["dynamic_suites"],
                "audit_worker.dynamic_suites",
                nonempty_items=True,
            )
            dyn_suites_list: list[str] = []
            for idx, item in enumerate(raw_dyn_suites):
                norm = item.strip().lower()
                if norm not in _ALLOWED_DYNAMIC_SUITES:
                    raise ConfigError(
                        f"audit_worker.dynamic_suites[{idx}] unsupported value {item!r} "
                        f"(allowed: {sorted(_ALLOWED_DYNAMIC_SUITES)})."
                    )
                if norm not in dyn_suites_list:
                    dyn_suites_list.append(norm)
            if not dyn_suites_list:
                raise ConfigError("audit_worker.dynamic_suites must be a non-empty list.")
            dynamic_suites = tuple(dyn_suites_list)
        else:
            dynamic_suites = _DEFAULT_DYNAMIC_SUITES

        audit_worker = AuditWorkerConfig(
            url=aw_url,
            token_file=token_file,
            token_env=token_env,
            timeout_s=aw_timeout_s,
            health_timeout_s=health_timeout_s,
            fail_open=fail_open,
            max_static_bytes=max_static_bytes,
            max_rag_bytes=max_rag_bytes,
            rag_top_k=rag_top_k,
            suites=suites,
            dynamic_enabled=dynamic_enabled,
            dynamic_timeout_s=dynamic_timeout_s,
            dynamic_queue_wait_timeout_s=dynamic_queue_wait_timeout_s,
            dynamic_poll_interval_s=dynamic_poll_interval_s,
            max_dynamic_bytes=max_dynamic_bytes,
            max_mutation_bytes=max_mutation_bytes,
            max_coverage_bytes=max_coverage_bytes,
            dynamic_suites=dynamic_suites,
        )

    webhook: WebhookConfig | None = None
    if "webhook" in raw:
        wh_tbl = _require_table(raw, "webhook", required=True)
        _check_unknown_keys(wh_tbl, _WEBHOOK_KEYS, "webhook")
        raw_wh_url = _as_str(wh_tbl.get("url", ""), "webhook.url")
        if raw_wh_url:
            wh_url = _validate_url(
                raw_wh_url,
                "webhook.url",
                allowed_schemes=("https",),
                allow_query_fragment=True,
            )
        else:
            wh_url = ""
        wh_url_env = _validate_env_name(
            wh_tbl.get("url_env", "WEBHOOK_URL"),
            "webhook.url_env",
            allow_empty=True,
        )
        wh_timeout_s = _as_positive_float(
            wh_tbl.get("timeout_s", 10.0),
            "webhook.timeout_s",
        )
        if not (1.0 <= wh_timeout_s <= 30.0):
            raise ConfigError(
                f"webhook.timeout_s must be between 1.0 and 30.0 (got {wh_timeout_s})."
            )
        raw_pr_wh_url = _as_str(wh_tbl.get("post_review_url", ""), "webhook.post_review_url")
        if raw_pr_wh_url:
            pr_wh_url = _validate_url(
                raw_pr_wh_url,
                "webhook.post_review_url",
                allowed_schemes=("https",),
                allow_query_fragment=True,
            )
        else:
            pr_wh_url = ""
        pr_wh_url_env = _validate_env_name(
            wh_tbl.get("post_review_url_env", ""),
            "webhook.post_review_url_env",
            allow_empty=True,
        )
        webhook = WebhookConfig(
            url=wh_url,
            url_env=wh_url_env,
            timeout_s=wh_timeout_s,
            post_review_url=pr_wh_url,
            post_review_url_env=pr_wh_url_env,
        )

    return BotConfig(
        repository=repository,
        pipeline=pipeline,
        backends=backends,
        direct_sync=direct_sync,
        audit_worker=audit_worker,
        webhook=webhook,
    )


def apply_pipeline_overrides(
    cfg: BotConfig,
    *,
    audit_a: str | None = None,
    audit_b: str | None = None,
    judge: str | None = None,
    checklist_auditor: str | None = None,
    challenger: str | None = None,
    active_breaker: str | None = None,
) -> BotConfig:
    """Return a BotConfig with validated runtime overrides for pipeline roles."""
    updates: dict[str, Any] = {}
    for role, flag, raw in (
        ("audit_a", "--audit-a", audit_a),
        ("audit_b", "--audit-b", audit_b),
        ("judge", "--judge", judge),
    ):
        if raw is None:
            continue
        chosen = _as_nonempty_str(raw, flag)
        if chosen not in cfg.backends:
            raise ConfigError(
                f"{flag} references unknown backend {chosen!r} "
                f"(available: {sorted(cfg.backends)})."
            )
        updates[role] = chosen

    for role, flag, raw in (
        ("checklist_auditor", "--checklist-auditor", checklist_auditor),
        ("challenger", "--challenger", challenger),
        ("active_breaker", "--active-breaker", active_breaker),
    ):
        if raw is None:
            continue
        chosen_opt = _as_str(raw, flag)
        if chosen_opt and chosen_opt not in cfg.backends:
            raise ConfigError(
                f"{flag} references unknown backend {chosen_opt!r} "
                f"(available: {sorted(cfg.backends)})."
            )
        updates[role] = chosen_opt

    if not updates:
        return cfg
    return replace(cfg, pipeline=replace(cfg.pipeline, **updates))
