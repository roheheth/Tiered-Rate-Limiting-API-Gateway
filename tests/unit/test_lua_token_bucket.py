"""Lua token bucket unit tests + shared parity suite reused against real Redis in integration."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from freezegun import freeze_time
from middleware.rate_limiter import LUA_TOKEN_BUCKET

pytestmark = pytest.mark.unit


async def run_lua_token_bucket_suite(
    redis_client: Any,
    *,
    advance_clock: Callable[[float], Awaitable[None]],
    key_prefix: str,
    window_sec: int = 60,
) -> None:
    """
    Execute the complete Lua token-bucket behavioral suite against either
    FakeRedis (unit, frozen clock) or a real Redis instance (integration).
    """
    script = redis_client.register_script(LUA_TOKEN_BUCKET)
    ttl_margin_ms = 5000

    def _rate(cap: int) -> float:
        return cap / (window_sec * 1000.0)

    # 1. Burst admission and exhaustion (capacity=5)
    k_burst = f"{key_prefix}:burst:{uuid.uuid4().hex[:8]}"
    cap = 5
    for idx in range(cap):
        res = await script(keys=[k_burst], args=[cap, _rate(cap), ttl_margin_ms])
        assert int(res[0]) == 1
        assert int(res[1]) == cap - 1 - idx
        assert int(res[2]) == 0
        assert int(res[3]) >= 1

    # 6th call rejected with retry_after >= 1 and remaining == 0
    denied = await script(keys=[k_burst], args=[cap, _rate(cap), ttl_margin_ms])
    assert int(denied[0]) == 0
    assert int(denied[1]) == 0
    assert int(denied[2]) >= 1
    assert int(denied[3]) >= 1

    # 2. Key TTL strictly > window_sec * 1000
    pttl = await redis_client.pttl(k_burst)
    assert pttl > window_sec * 1000
    assert pttl <= (window_sec * 1000) + ttl_margin_ms + 1000

    # 3. Sub-token elapsed time does NOT mint a full token; full refill interval DOES
    one_token_sec = window_sec / cap
    await advance_clock(one_token_sec * 0.25)
    still_denied = await script(keys=[k_burst], args=[cap, _rate(cap), ttl_margin_ms])
    assert int(still_denied[0]) == 0

    await advance_clock(one_token_sec * 0.90)  # total ~1.15 tokens since exhaustion
    refilled = await script(keys=[k_burst], args=[cap, _rate(cap), ttl_margin_ms])
    assert int(refilled[0]) == 1

    # 4. Idle >= full window restores capacity without overflowing (5 -> consumes 1 -> remaining == 4)
    await advance_clock(window_sec * 1.25)
    after_idle = await script(keys=[k_burst], args=[cap, _rate(cap), ttl_margin_ms])
    assert int(after_idle[0]) == 1
    assert int(after_idle[1]) == 4

    # 5. Distinct keys remain completely isolated
    k_other = f"{key_prefix}:other:{uuid.uuid4().hex[:8]}"
    other_first = await script(keys=[k_other], args=[cap, _rate(cap), ttl_margin_ms])
    assert int(other_first[0]) == 1
    assert int(other_first[1]) == 4

    # 6. Dynamic capacity upgrade (5 -> 20 credits delta without losing state) & downgrade clamp
    k_tier = f"{key_prefix}:tier:{uuid.uuid4().hex[:8]}"
    await script(keys=[k_tier], args=[5, _rate(5), ttl_margin_ms])  # remaining=4
    upgraded = await script(keys=[k_tier], args=[20, _rate(20), ttl_margin_ms])  # 4 + 15 - 1 = 18
    assert int(upgraded[0]) == 1
    assert int(upgraded[1]) == 18

    downgraded = await script(keys=[k_tier], args=[3, _rate(3), ttl_margin_ms])
    assert int(downgraded[0]) == 1
    assert int(downgraded[1]) == 0  # max(0, 18 + (3 - 20)) = 1 -> -1 = 0

    # 7. Stored last_updated ahead of TIME (clock skew) clamps elapsed_ms >= 0 safely
    k_skew = f"{key_prefix}:skew:{uuid.uuid4().hex[:8]}"
    await script(keys=[k_skew], args=[5, _rate(5), ttl_margin_ms])
    future_ms = int(await redis_client.hget(k_skew, "last_updated")) + 300_000
    await redis_client.hset(k_skew, "last_updated", future_ms)
    skew_res = await script(keys=[k_skew], args=[5, _rate(5), ttl_margin_ms])
    assert int(skew_res[0]) == 1
    assert int(skew_res[1]) == 3


async def test_lua_token_bucket_with_fakeredis_and_frozen_clock(fake_redis):
    with freeze_time("2026-01-15 12:00:00") as frozen:

        async def _tick(seconds: float) -> None:
            frozen.tick(seconds)

        await run_lua_token_bucket_suite(fake_redis, advance_clock=_tick, key_prefix="unit")

        # Additional deterministic expiry check under frozen clock: key expires after TTL elapses
        script = fake_redis.register_script(LUA_TOKEN_BUCKET)
        await script(keys=["unit:ttl-expire"], args=[5, 5 / 60_000.0, 5000])
        assert await fake_redis.exists("unit:ttl-expire") == 1
        frozen.tick(66)
        assert await fake_redis.exists("unit:ttl-expire") == 0


def test_lua_script_uses_server_redis_time_and_single_round_trip():
    assert "redis.call('TIME')" in LUA_TOKEN_BUCKET
    assert "redis.call('PEXPIRE'" in LUA_TOKEN_BUCKET
    assert "tonumber(ARGV[4])" not in LUA_TOKEN_BUCKET
