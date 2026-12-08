"""Real Redis integration verification of the Lua token bucket (parity with fakeredis + concurrency)."""

from __future__ import annotations

import asyncio
import uuid

import pytest
from middleware.rate_limiter import LUA_TOKEN_BUCKET

from tests.unit.test_lua_token_bucket import run_lua_token_bucket_suite

pytestmark = pytest.mark.integration


async def test_lua_token_bucket_parity_against_real_redis(real_redis):
    redis_client, _redis_url, prefix = real_redis

    # Run the exact same behavioral suite used on fakeredis against real Redis (2s window for sub-second tick speed)
    await run_lua_token_bucket_suite(
        redis_client,
        advance_clock=asyncio.sleep,
        key_prefix=f"{prefix}lua",
        window_sec=2,
    )

    # Also verify full 60s production window produces PEXPIRE TTL strictly > 60_000 ms
    script = redis_client.register_script(LUA_TOKEN_BUCKET)
    ttl_key = f"{prefix}lua:ttl60:{uuid.uuid4().hex[:8]}"
    await script(keys=[ttl_key], args=[5, 5 / 60_000.0, 5000])
    pttl = await redis_client.pttl(ttl_key)
    assert pttl > 60_000


async def test_lua_atomic_admission_under_20_concurrent_requests(real_redis):
    redis_client, _redis_url, prefix = real_redis
    script = redis_client.register_script(LUA_TOKEN_BUCKET)
    conc_key = f"{prefix}lua:concurrent:{uuid.uuid4().hex[:8]}"

    # Capacity=5 over 60s, 20 simultaneous EVALSHA calls -> strictly 5 admitted, 15 denied
    results = await asyncio.gather(
        *[script(keys=[conc_key], args=[5, 5 / 60_000.0, 5000]) for _ in range(20)]
    )
    allowed_count = sum(1 for r in results if int(r[0]) == 1)
    denied_count = sum(1 for r in results if int(r[0]) == 0)
    assert allowed_count == 5
    assert denied_count == 15
