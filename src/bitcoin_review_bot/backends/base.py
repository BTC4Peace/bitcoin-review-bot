"""Base reviewer backend interface, shared types, secret stripping, and redaction helpers."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence

from bitcoin_review_bot.models import PreflightResult, StageRequest, StageResult

STRIPPED_SECRET_ENV_KEYS: tuple[str, ...] = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AI_API_KEY",
    "GROK_API_KEY",
    "XAI_API_KEY",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "WEBHOOK_URL",
    "WORKER_WEBHOOK_URL",
)

_STRIPPED_SECRET_UPPER: frozenset[str] = frozenset(k.upper() for k in STRIPPED_SECRET_ENV_KEYS)


def build_clean_subprocess_env(
    base_env: Mapping[str, str] | None = None,
    *,
    allowlist_keys: Iterable[str],
    extra_strip: Iterable[str] = (),
    strip_git_config: bool = True,
    strip_python_env: bool = False,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a minimal, secret-stripped subprocess environment from an explicit allowlist."""
    source = os.environ if base_env is None else base_env
    allow_upper = {k.upper() for k in allowlist_keys}
    strip_upper = _STRIPPED_SECRET_UPPER | {k.upper() for k in extra_strip}

    cleaned: dict[str, str] = {}
    for key, val in source.items():
        key_up = key.upper()
        if key_up in strip_upper:
            continue
        if strip_git_config and key_up.startswith("GIT_CONFIG"):
            continue
        if strip_python_env and key_up.startswith("PYTHON"):
            continue
        if key_up in allow_upper:
            cleaned[key] = val

    if extra_env:
        for key, val in extra_env.items():
            cleaned[key] = val

    return cleaned


def redact_secrets(text: str, secrets: Sequence[str] | None = ()) -> str:
    """Replace any non-empty secret strings in text with [REDACTED]."""
    if not text:
        return text
    out = text
    candidates = [s for s in (secrets or ()) if isinstance(s, str) and s]
    for env_key in STRIPPED_SECRET_ENV_KEYS:
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            candidates.append(env_val)
    # Replace longest secrets first to avoid partial-match artifacts
    for secret in sorted(set(candidates), key=len, reverse=True):
        if len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    return out


class ReviewerBackend(ABC):
    """Pluggable backend interface for Audit A, Audit B, and Judge stages."""

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def run_stage(self, request: StageRequest) -> StageResult:
        """Execute a single audit or synthesis stage and return a StageResult."""

    def check_credits(self, *, force: bool = False) -> PreflightResult:
        """Verify account credits/quota before running an audit (zero-token preflight)."""
        return PreflightResult(
            backend_name=self.name,
            ok=True,
            summary="no credit check configured",
        )


__all__ = [
    "PreflightResult",
    "ReviewerBackend",
    "STRIPPED_SECRET_ENV_KEYS",
    "StageRequest",
    "StageResult",
    "build_clean_subprocess_env",
    "redact_secrets",
]
