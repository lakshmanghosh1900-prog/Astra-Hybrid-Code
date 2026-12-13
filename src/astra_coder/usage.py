"""Finite, bounded accounting values shared by provider and policy boundaries."""

from __future__ import annotations

import math

MAX_TOKENS = 2**63 - 1
MAX_COST = 1e100


def usage_error(tokens: object, cost: object) -> str | None:
    if type(tokens) is not int or not isinstance(cost, int | float) or isinstance(cost, bool):
        return "usage must contain integer tokens and finite numeric cost"
    if tokens < 0 or cost < 0:
        return "usage cannot be negative"
    if tokens > MAX_TOKENS or cost > MAX_COST or not math.isfinite(cost):
        return "usage exceeds finite accounting bounds"
    return None
