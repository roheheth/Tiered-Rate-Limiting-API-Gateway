"""Deterministic asynchronous polling helpers (avoids blind time.sleep calls in tests)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable


async def wait_until(
    predicate: Callable[[], bool | Awaitable[bool]],
    *,
    timeout_sec: float = 2.0,
    interval: float = 0.01,
    description: str = "condition",
) -> None:
    """Poll ``predicate`` until it returns True or raise AssertionError on timeout."""
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        res = predicate()
        if asyncio.iscoroutine(res) or asyncio.isfuture(res):
            res = await res
        if res:
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"Timed out after {timeout_sec:.2f}s waiting for {description}")
