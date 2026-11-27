"""Config-driven AI provider registry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from bitcoin_review_bot.config import BackendConfig
from bitcoin_review_bot.providers.base import BaseProvider
from bitcoin_review_bot.providers.gemini import GeminiProvider
from bitcoin_review_bot.providers.openai_compat import OpenAICompatProvider
from bitcoin_review_bot.tools import TOOL_SPECS


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    kind: str
    default_model: str
    default_api_url: str = ""


PROVIDERS: dict[str, ProviderSpec] = {
    "deepseek_api": ProviderSpec(
        kind="openai_compat",
        default_model="deepseek-reasoner",
        default_api_url="https://api.deepseek.com/chat/completions",
    ),
    "deepseek": ProviderSpec(
        kind="openai_compat",
        default_model="deepseek-reasoner",
        default_api_url="https://api.deepseek.com/chat/completions",
    ),
    "openai_compat": ProviderSpec(
        kind="openai_compat",
        default_model="",
        default_api_url="",
    ),
    "gemini_api": ProviderSpec(
        kind="gemini",
        default_model="gemini-2.5-pro",
        default_api_url="",
    ),
    "gemini": ProviderSpec(
        kind="gemini",
        default_model="gemini-2.5-pro",
        default_api_url="",
    ),
}


def create_provider(
    provider_kind: str,
    *,
    model: str = "",
    api_url: str = "",
    api_key: str,
    tool_specs: list[dict[str, Any]] | None = None,
    provider_name: str = "",
) -> BaseProvider:
    """Create a multi-round LLM provider instance from explicit parameters."""
    spec = PROVIDERS.get(provider_kind)
    if spec is None:
        raise ValueError(f"Unknown provider kind: {provider_kind!r}")

    resolved_model = (model or spec.default_model).strip()
    resolved_url = (api_url or spec.default_api_url).strip()
    resolved_name = (provider_name or provider_kind).strip()
    specs = TOOL_SPECS if tool_specs is None else tool_specs

    if spec.kind == "openai_compat":
        return OpenAICompatProvider(
            provider_name=resolved_name,
            api_url=resolved_url,
            model=resolved_model,
            api_key=api_key,
            tool_specs=specs,
        )
    if spec.kind == "gemini":
        return GeminiProvider(
            model=resolved_model,
            api_key=api_key,
            tool_specs=specs,
            api_url=resolved_url,
        )
    raise ValueError(f"Unsupported provider kind: {spec.kind!r}")


def create_provider_from_config(
    cfg: BackendConfig,
    *,
    api_key: str,
    tool_specs: list[dict[str, Any]] | None = None,
) -> BaseProvider:
    """Create a provider instance directly from a validated BackendConfig."""
    return create_provider(
        cfg.kind,
        model=cfg.model,
        api_url=cfg.api_url,
        api_key=api_key,
        tool_specs=tool_specs,
        provider_name=cfg.name,
    )
