"""Unit tests for rate limiting tiers, refills, multi-user IP isolation, proxy parsing, and fail modes."""

from __future__ import annotations

import ipaddress
import os

import httpx
import pytest
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings
from freezegun import freeze_time
from middleware.rate_limiter import (
    RedisCircuitBreaker,
    get_client_ip_from_scope,
    pick_most_restrictive_headers,
)

from shared.jwt_utils import create_access_token

pytestmark = pytest.mark.unit


def _token(sub: str, role: str) -> str:
    tok, _ = create_access_token(
        user_id=sub,
        username=sub,
        role=role,
        ttl_seconds=300,
        secret=os.environ["JWT_SECRET"],
    )
    return tok


class _FailingRedis:
    """Simulated unreachable Redis client raising ConnectionError on every call."""

    def register_script(self, _lua: str):
        async def _boom(*_args, **_kwargs):
            raise ConnectionError("Redis TCP connection refused")

        return _boom

    async def ping(self):
        raise ConnectionError("Redis TCP connection refused")

    async def mget(self, *_keys):
        raise ConnectionError("Redis TCP connection refused")


def test_pick_most_restrictive_headers():
    h_high = {"X-RateLimit-Limit": "50", "X-RateLimit-Remaining": "49", "X-RateLimit-Reset": "60"}
    h_low = {"X-RateLimit-Limit": "5", "X-RateLimit-Remaining": "3", "X-RateLimit-Reset": "60"}
    assert pick_most_restrictive_headers(h_high, h_low) == h_low
    assert pick_most_restrictive_headers(h_low, h_high) == h_low
    assert pick_most_restrictive_headers({}, h_low) == h_low
    assert pick_most_restrictive_headers(h_low, {}) == h_low

    h_tie_ip = {"X-RateLimit-Limit": "50", "X-RateLimit-Remaining": "4", "X-RateLimit-Reset": "60"}
    h_tie_user = {"X-RateLimit-Limit": "5", "X-RateLimit-Remaining": "4", "X-RateLimit-Reset": "60"}
    assert pick_most_restrictive_headers(h_tie_ip, h_tie_user) == h_tie_user


def test_trusted_proxy_ip_extraction():
    untrusted_scope = {
        "client": ("198.51.100.99", 5555),
        "headers": [(b"x-forwarded-for", b"1.2.3.4")],
    }
    assert get_client_ip_from_scope(untrusted_scope) == "198.51.100.99"

    class _MockApp:
        class state:
            gateway_deps = type(
                "_D",
                (),
                {
                    "settings": type(
                        "_S",
                        (),
                        {
                            "trusted_proxy_networks": [
                                ipaddress.ip_network("10.0.0.0/8"),
                                ipaddress.ip_network("172.16.0.0/12"),
                            ],
                            "trusted_proxy_hops": 0,
                        },
                    )()
                },
            )()

    trusted_scope = {
        "app": _MockApp(),
        "client": ("10.1.2.3", 5555),
        "headers": [(b"x-forwarded-for", b"203.0.113.10, 172.16.0.5")],
    }
    assert get_client_ip_from_scope(trusted_scope) == "203.0.113.10"

    bad_xff_scope = {
        "app": _MockApp(),
        "client": ("10.1.2.3", 5555),
        "headers": [(b"x-forwarded-for", b"not-an-ip, 172.16.0.5")],
    }
    assert get_client_ip_from_scope(bad_xff_scope) == "10.1.2.3"


async def test_free_and_premium_tiers_and_frozen_refill(gateway_factory, fake_upstream):
    with freeze_time("2026-04-01 09:00:00") as frozen:
        cfg = GatewaySettings(
            jwt_secret=os.environ["JWT_SECRET"],
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            redis_key_prefix="unit-rl:",
        )
        app = gateway_factory(settings=cfg)
        free_tok = _token("user-free-1", "free")
        prem_tok = _token("user-prem-1", "premium")

        async with (
            LifespanManager(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
        ):
            # Free tier: 5 allowed, 6th returns 429 with Retry-After >= 1 and 0 extra upstream hits
            for idx in range(5):
                r = await c.get("/api/orders", headers={"Authorization": f"Bearer {free_tok}"})
                assert r.status_code == 200
                assert r.headers["x-ratelimit-limit"] == "5"
                assert r.headers["x-ratelimit-remaining"] == str(4 - idx)

            up_count_before_429 = len(fake_upstream.received_requests)
            r_429 = await c.get("/api/orders", headers={"Authorization": f"Bearer {free_tok}"})
            assert r_429.status_code == 429
            assert int(r_429.headers["retry-after"]) >= 1
            assert r_429.headers["x-ratelimit-remaining"] == "0"
            assert len(fake_upstream.received_requests) == up_count_before_429

            # Advance clock 13 seconds -> 1 token refilled (5/60s = 12s/token) -> allowed!
            frozen.tick(13)
            r_refill = await c.get("/api/orders", headers={"Authorization": f"Bearer {free_tok}"})
            assert r_refill.status_code == 200

            # Premium tier: 20 allowed, 21st returns 429
            for idx in range(20):
                rp = await c.get("/api/orders", headers={"Authorization": f"Bearer {prem_tok}"})
                assert rp.status_code == 200, (
                    f"Premium req {idx} unexpected status {rp.status_code}"
                )
                assert rp.headers["x-ratelimit-limit"] == "20"

            rp_429 = await c.get("/api/orders", headers={"Authorization": f"Bearer {prem_tok}"})
            assert rp_429.status_code == 429
            assert int(rp_429.headers["retry-after"]) >= 1


async def test_seven_free_users_behind_same_ip_remain_isolated(gateway_factory, fake_upstream):
    """
    Permanent regression test: 7 free users behind a shared IP must each get their full
    5-request quota (35 total admitted < IP limit 50), never starving each other.
    """
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        trusted_proxy_networks=[ipaddress.ip_network("127.0.0.0/8")],
        ip_rate_limit_capacity=50,
        redis_key_prefix="unit-shared-ip:",
    )
    app = gateway_factory(settings=cfg)
    tokens = [_token(f"shared-ip-user-{i}", "free") for i in range(7)]

    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        for tok in tokens:
            for req_idx in range(5):
                r = await c.get(
                    "/api/orders",
                    headers={
                        "Authorization": f"Bearer {tok}",
                        "X-Forwarded-For": "203.0.113.50",
                    },
                )
                assert r.status_code == 200, f"req {req_idx} failed"
            r_blocked = await c.get(
                "/api/orders",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-Forwarded-For": "203.0.113.50",
                },
            )
            assert r_blocked.status_code == 429

    assert len(fake_upstream.received_requests) == 35


async def test_free_user_behind_same_ip_never_clamps_premium_bucket(gateway_factory, fake_upstream):
    """Exhausting a free user behind a shared IP must never clamp or shrink a premium user's 20-token bucket."""
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        trusted_proxy_networks=[ipaddress.ip_network("127.0.0.0/8")],
        ip_rate_limit_capacity=50,
        redis_key_prefix="unit-no-clamp:",
    )
    app = gateway_factory(settings=cfg)
    free_tok = _token("shared-free-user", "free")
    prem_tok = _token("shared-prem-user", "premium")

    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        for _ in range(5):
            assert (
                await c.get(
                    "/api/orders",
                    headers={
                        "Authorization": f"Bearer {free_tok}",
                        "X-Forwarded-For": "203.0.113.51",
                    },
                )
            ).status_code == 200
        assert (
            await c.get(
                "/api/orders",
                headers={"Authorization": f"Bearer {free_tok}", "X-Forwarded-For": "203.0.113.51"},
            )
        ).status_code == 429

        for idx in range(20):
            r = await c.get(
                "/api/orders",
                headers={"Authorization": f"Bearer {prem_tok}", "X-Forwarded-For": "203.0.113.51"},
            )
            assert r.status_code == 200, f"Premium req {idx} unexpected status {r.status_code}"
            assert r.headers["x-ratelimit-limit"] == "20"

        r_over = await c.get(
            "/api/orders",
            headers={"Authorization": f"Bearer {prem_tok}", "X-Forwarded-For": "203.0.113.51"},
        )
        assert r_over.status_code == 429

    assert len(fake_upstream.received_requests) == 25


async def test_garbage_token_flood_and_auth_ip_limiter(gateway_factory, fake_upstream):
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        ip_rate_limit_capacity=6,
        auth_rate_limit_capacity=3,
        redis_key_prefix="unit-flood:",
    )
    app = gateway_factory(settings=cfg)
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        # Stricter auth IP limiter (cap=3) blocks 4th /auth/login before hitting upstream
        for _ in range(3):
            r = await c.post("/auth/login", json={"username": "u", "password": "p"})
            assert r.status_code == 200
        r_auth_429 = await c.post("/auth/login", json={"username": "u", "password": "p"})
        assert r_auth_429.status_code == 429
        assert len(fake_upstream.received_requests) == 3

        # Garbage-token flood hits general IP limiter (cap=6) returning 429 instead of 401 indefinitely
        statuses = []
        for i in range(8):
            rg = await c.get("/api/orders", headers={"Authorization": f"Bearer garbage-{i}"})
            statuses.append(rg.status_code)
        assert statuses[:6] == [401] * 6
        assert statuses[6:] == [429, 429]


async def test_redis_down_open_vs_closed_policies_and_circuit_recovery(fake_upstream):
    with freeze_time("2026-04-01 12:00:00") as frozen:
        failing = _FailingRedis()
        from config.settings import GatewaySettings
        from main import create_app
        from proxy.resilience import UpstreamRegistry
        from routes.routes_config import ROUTES_CONFIG, UPSTREAM_CONFIGS

        # 1. Fail-CLOSED general + auth + revocation -> returns 503 + Retry-After (NEVER 500)
        breaker_closed = RedisCircuitBreaker(
            failure_threshold=2, failure_window_sec=30.0, cooldown_sec=10.0, log_interval_sec=5.0
        )
        cfg_closed = GatewaySettings(
            jwt_secret=os.environ["JWT_SECRET"],
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            rate_limit_fail_mode_general="closed",
            rate_limit_fail_mode_auth="closed",
            revocation_fail_mode="closed",
        )
        app_closed = create_app(
            cfg_closed,
            redis_client_override=failing,
            circuit_breaker_override=breaker_closed,
            routes_config=ROUTES_CONFIG,
            upstream_configs=UPSTREAM_CONFIGS,
            upstream_registry_override=UpstreamRegistry(),
            http_transport_override=fake_upstream,
        )
        async with (
            LifespanManager(app_closed),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_closed), base_url="http://test"
            ) as c_closed,
        ):
            r1 = await c_closed.get("/api/users")
            r2 = await c_closed.get("/api/users")
            r3 = await c_closed.post("/auth/login", json={"username": "a", "password": "b"})
            for r in (r1, r2, r3):
                assert r.status_code == 503
                assert int(r.headers["retry-after"]) >= 1
            assert breaker_closed.state == "open"
            assert len(fake_upstream.received_requests) == 0

            # /health/ready fails closed cleanly under CLOSED general fail policy
            r_ready_closed = await c_closed.get("/health/ready")
            assert r_ready_closed.status_code == 503
            assert int(r_ready_closed.headers["retry-after"]) >= 1

            # Cooldown advances -> half-open probe fires when Redis recovers (here test fail-open too)
            frozen.tick(11)
            assert breaker_closed.allow_request() == (True, True)
            breaker_closed.record_success()
            assert breaker_closed.state == "closed"

        # 2. Fail-OPEN general allows public GET even when Redis is down; protected fails closed on revocation
        breaker_open = RedisCircuitBreaker(
            failure_threshold=2, failure_window_sec=30.0, cooldown_sec=10.0, log_interval_sec=5.0
        )
        cfg_open = GatewaySettings(
            jwt_secret=os.environ["JWT_SECRET"],
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            rate_limit_fail_mode_general="open",
            rate_limit_fail_mode_auth="closed",
            revocation_fail_mode="closed",
        )
        app_open = create_app(
            cfg_open,
            redis_client_override=failing,
            circuit_breaker_override=breaker_open,
            routes_config=ROUTES_CONFIG,
            upstream_configs=UPSTREAM_CONFIGS,
            upstream_registry_override=UpstreamRegistry(),
            http_transport_override=fake_upstream,
        )
        tok = _token("open-mode-usr", "free")
        async with (
            LifespanManager(app_open),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_open), base_url="http://test"
            ) as c_open,
        ):
            r_pub = await c_open.get("/api/users")
            assert r_pub.status_code == 200
            r_ready_open = await c_open.get("/health/ready")
            assert r_ready_open.status_code == 503
            assert r_ready_open.json()["redis"] == "unavailable"
            r_prot = await c_open.get("/api/orders", headers={"Authorization": f"Bearer {tok}"})
            assert r_prot.status_code == 503
            assert int(r_prot.headers["retry-after"]) >= 1
