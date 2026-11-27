"""Pluggable reviewer backend registry and shared exports."""

from __future__ import annotations

from bitcoin_review_bot.backends.agy_cli import AgyCliBackend
from bitcoin_review_bot.backends.base import (
    STRIPPED_SECRET_ENV_KEYS,
    ReviewerBackend,
    StageRequest,
    StageResult,
)
from bitcoin_review_bot.backends.deepseek_api import DeepSeekApiBackend
from bitcoin_review_bot.config import BackendConfig


SUPPORTED_BACKEND_KINDS: frozenset[str] = frozenset(
    {"deepseek_api", "openai_compat", "agy_cli"}
)


def create_backend(name: str, cfg: BackendConfig) -> ReviewerBackend:
    """Instantiate a ReviewerBackend from a validated BackendConfig."""
    if cfg.kind in ("deepseek_api", "openai_compat"):
        return DeepSeekApiBackend(name, cfg)
    if cfg.kind == "agy_cli":
        return AgyCliBackend(name, cfg)
    raise ValueError(f"Unsupported backend kind: {cfg.kind!r} (backend {name!r})")


__all__ = [
    "AgyCliBackend",
    "DeepSeekApiBackend",
    "ReviewerBackend",
    "STRIPPED_SECRET_ENV_KEYS",
    "SUPPORTED_BACKEND_KINDS",
    "StageRequest",
    "StageResult",
    "create_backend",
]
