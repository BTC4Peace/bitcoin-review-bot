"""Hypothesis profile registration with graceful pure-stdlib fallback."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, TypeVar

_F = TypeVar("_F", bound=Callable[..., Any])

try:
    import hypothesis
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st
except ImportError:
    hypothesis = None  # type: ignore[assignment]

    class _DummyStrategy:
        def __or__(self, other: Any) -> _DummyStrategy:
            return self

        def __ror__(self, other: Any) -> _DummyStrategy:
            return self

        def map(self, fn: Any) -> _DummyStrategy:
            return self

        def flatmap(self, fn: Any) -> _DummyStrategy:
            return self

        def filter(self, fn: Any) -> _DummyStrategy:
            return self

    class _FallbackStrategies:
        @staticmethod
        def composite(_fn: Callable[..., Any]) -> Callable[..., _DummyStrategy]:
            def _strategy_factory(*_args: Any, **_kwargs: Any) -> _DummyStrategy:
                return _DummyStrategy()

            return _strategy_factory

        def __getattr__(self, _name: str) -> Any:
            def _factory(*_args: Any, **_kwargs: Any) -> _DummyStrategy:
                return _DummyStrategy()

            return _factory

    st = _FallbackStrategies()  # type: ignore[assignment]

    def given(*_args: Any, **_kwargs: Any) -> Callable[[_F], _F]:
        def _decorator(fn: _F) -> _F:
            return fn

        return _decorator

    def settings(*_args: Any, **_kwargs: Any) -> Callable[[_F], _F]:
        def _decorator(fn: _F) -> _F:
            return fn

        return _decorator

    ACTIVE_PROFILE = "unavailable"
else:
    settings.register_profile(
        "ci_fast",
        max_examples=200,
        derandomize=True,
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.register_profile(
        "ci_deep",
        max_examples=1500,
        derandomize=False,
        deadline=None,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    settings.register_profile(
        "ci_nightly",
        max_examples=5000,
        derandomize=False,
        deadline=None,
        print_blob=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    ACTIVE_PROFILE = os.environ.get("HYPOTHESIS_PROFILE", "ci_fast").strip() or "ci_fast"
    settings.load_profile(ACTIVE_PROFILE)

__all__ = [
    "ACTIVE_PROFILE",
    "given",
    "hypothesis",
    "settings",
    "st",
]
