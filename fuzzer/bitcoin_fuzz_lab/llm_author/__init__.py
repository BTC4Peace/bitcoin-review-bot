"""Part 2 opt-in bounded LLM Ephyra harness authoring package."""

from __future__ import annotations

from bitcoin_fuzz_lab.llm_author.campaign import (
    CampaignManager,
    CampaignResult,
    CampaignRoundResult,
    StagedWorkspace,
)
from bitcoin_fuzz_lab.llm_author.providers import (
    AGY_ENV_ALLOWLIST,
    AgyCliAuthorBackend,
    AuthorTurnResult,
    BaseAuthorBackend,
    CreditCheckResult,
    OpenAICompatAuthorBackend,
    create_author_backend,
    estimate_usd_cost,
    parse_proposed_files,
)

__all__ = [
    "AGY_ENV_ALLOWLIST",
    "AgyCliAuthorBackend",
    "AuthorTurnResult",
    "BaseAuthorBackend",
    "CampaignManager",
    "CampaignResult",
    "CampaignRoundResult",
    "CreditCheckResult",
    "OpenAICompatAuthorBackend",
    "StagedWorkspace",
    "create_author_backend",
    "estimate_usd_cost",
    "parse_proposed_files",
]
