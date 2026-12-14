"""Court-approved AST waiver annotation helpers for pre-existing W0 boundary tests."""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

_T = TypeVar("_T")


def allow_mock(*_waiver_ids: str) -> Callable[[_T], _T]:
    """Annotate a court-waived legacy W0 boundary test for crystal_clean ast-scan."""

    def _decorator(obj: _T) -> _T:
        return obj

    return _decorator
