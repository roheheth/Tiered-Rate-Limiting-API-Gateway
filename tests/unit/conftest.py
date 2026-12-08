"""Unit test fixtures providing isolated in-memory gateway instances and fake backends."""

from __future__ import annotations

import copy
import os
from typing import Any

import fakeredis.aioredis
import pytest
from config.settings import GatewaySettings
from main import create_app
from middleware.rate_limiter import RedisCircuitBreaker
from proxy.resilience import UpstreamRegistry
from routes.routes_config import ROUTES_CONFIG, UPSTREAM_CONFIGS

from tests.helpers.fake_upstream import FakeUpstreamTransport


@pytest.fixture
def fake_redis() -> fakeredis.aioredis.FakeRedis:
    return fakeredis.aioredis.FakeRedis(decode_responses=True)


@pytest.fixture
def fake_upstream() -> FakeUpstreamTransport:
    return FakeUpstreamTransport()


@pytest.fixture
def isolated_routes() -> dict[str, Any]:
    routes = copy.deepcopy(ROUTES_CONFIG)
    # Remove any route env overrides edge cases while preserving default semantics
    return routes


@pytest.fixture
def isolated_upstreams() -> dict[str, Any]:
    return copy.deepcopy(UPSTREAM_CONFIGS)


@pytest.fixture
def gateway_factory(
    fake_redis: fakeredis.aioredis.FakeRedis,
    fake_upstream: FakeUpstreamTransport,
    isolated_routes: dict[str, Any],
    isolated_upstreams: dict[str, Any],
):
    """Build isolated FastAPI gateway instances wired to FakeRedis + FakeUpstreamTransport."""

    def _build(
        *,
        settings: GatewaySettings | None = None,
        redis_override: Any = None,
        breaker_override: RedisCircuitBreaker | None = None,
        routes_override: dict[str, Any] | None = None,
        upstreams_override: dict[str, Any] | None = None,
        transport_override: Any = None,
    ):
        cfg = settings or GatewaySettings(
            jwt_secret=os.environ["JWT_SECRET"],
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            cors_allowed_origins=["https://app.example.com"],
        )
        return create_app(
            cfg,
            redis_client_override=fake_redis if redis_override is None else redis_override,
            circuit_breaker_override=breaker_override or RedisCircuitBreaker(),
            routes_config=isolated_routes if routes_override is None else routes_override,
            upstream_configs=isolated_upstreams
            if upstreams_override is None
            else upstreams_override,
            upstream_registry_override=UpstreamRegistry(),
            http_transport_override=(
                fake_upstream if transport_override is None else transport_override
            ),
        )

    return _build
