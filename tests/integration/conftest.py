"""Integration fixtures connecting real gateway + downstream apps to Redis (DB 15) & MongoDB."""

from __future__ import annotations

import contextlib
import importlib.util
import ipaddress
import os
import socket
import sys
import uuid
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import httpx
import pytest
import redis.asyncio as aioredis
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings
from dotenv import dotenv_values
from main import create_app as create_gateway_app
from middleware.rate_limiter import RedisCircuitBreaker
from motor.motor_asyncio import AsyncIOMotorClient
from proxy.resilience import UpstreamRegistry
from routes.routes_config import ROUTES_CONFIG, UPSTREAM_CONFIGS

from tests.helpers.guards import (
    assert_safe_test_mongo,
    assert_safe_test_redis,
    safe_cleanup_redis_prefix,
    safe_drop_test_mongo_db,
)
from tests.helpers.inprocess_transport import InProcessServicesTransport

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _tcp_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _dotenv_map() -> dict[str, str]:
    env_file = PROJECT_ROOT / ".env"
    if env_file.exists():
        return {k: v for k, v in dotenv_values(env_file).items() if v is not None}
    return {}


def _resolve_test_redis_url() -> str | None:
    explicit = os.getenv("TEST_REDIS_URL", "").strip()
    if explicit:
        return explicit
    dotenv = _dotenv_map()
    pw = os.getenv("REDIS_PASSWORD") or dotenv.get("REDIS_PASSWORD", "")
    auth = f":{quote_plus(pw)}@" if pw else ""
    for host, port in (("127.0.0.1", 6380), ("127.0.0.1", 6379), ("redis", 6379)):
        if _tcp_open(host, port):
            return f"redis://{auth}{host}:{port}/15"
    return None


def _resolve_test_mongo_uri() -> str | None:
    explicit = os.getenv("TEST_MONGO_URI", "").strip()
    if explicit:
        return explicit
    dotenv = _dotenv_map()
    user = os.getenv("MONGO_INITDB_ROOT_USERNAME") or dotenv.get("MONGO_INITDB_ROOT_USERNAME", "")
    pw = os.getenv("MONGO_INITDB_ROOT_PASSWORD") or dotenv.get("MONGO_INITDB_ROOT_PASSWORD", "")
    if not user or not pw:
        return None
    u_enc, p_enc = quote_plus(user), quote_plus(pw)
    for host, port in (("127.0.0.1", 27018), ("127.0.0.1", 27017), ("mongodb", 27017)):
        if _tcp_open(host, port):
            return f"mongodb://{u_enc}:{p_enc}@{host}:{port}/admin?authSource=admin"
    return None


def _load_service_module(mod_name: str, service_dir: Path) -> Any:
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    dir_str = str(service_dir)
    if dir_str not in sys.path:
        sys.path.insert(0, dir_str)
    spec = importlib.util.spec_from_file_location(mod_name, service_dir / "main.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def integration_urls() -> tuple[str, str]:
    redis_url = _resolve_test_redis_url()
    mongo_uri = _resolve_test_mongo_uri()
    if not redis_url or not mongo_uri:
        pytest.skip(
            "Integration suite skipped: set TEST_REDIS_URL/TEST_MONGO_URI or start dev Redis/Mongo"
        )
    assert_safe_test_redis(redis_url)
    return redis_url, mongo_uri


@pytest.fixture
async def real_redis(integration_urls: tuple[str, str]):
    redis_url, _ = integration_urls
    assert_safe_test_redis(redis_url)
    client = aioredis.from_url(redis_url, decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:
        await client.aclose()
        pytest.skip(f"Integration suite skipped: Redis unreachable ({type(exc).__name__})")
        return

    prefix = f"it:{uuid.uuid4().hex[:10]}:"
    try:
        yield client, redis_url, prefix
    finally:
        with contextlib.suppress(Exception):
            await safe_cleanup_redis_prefix(client, redis_url, prefix)
        await client.aclose()


@pytest.fixture
async def test_mongo_db(integration_urls: tuple[str, str]):
    _, mongo_uri = integration_urls
    db_name = assert_safe_test_mongo(f"gw_test_{uuid.uuid4().hex[:10]}")
    client: Any = AsyncIOMotorClient(mongo_uri, serverSelectionTimeoutMS=2500)
    try:
        await client.admin.command("ping")
    except Exception as exc:
        client.close()
        pytest.skip(f"Integration suite skipped: MongoDB unreachable ({type(exc).__name__})")
        return

    db = client[db_name]
    try:
        yield db, db_name
    finally:
        with contextlib.suppress(Exception):
            await safe_drop_test_mongo_db(client, db_name)
        client.close()


@pytest.fixture
async def integrated_gateway(real_redis, test_mongo_db):
    """Spin up gateway + real auth/user/product/order FastAPI apps wired over in-process ASGI."""
    redis_client, _redis_url, redis_prefix = real_redis
    mongo_db, _db_name = test_mongo_db

    # Ensure auth-service env checks pass during module import
    auth_mod = _load_service_module("svc_auth_main", PROJECT_ROOT / "services" / "auth-service")
    user_mod = _load_service_module("svc_user_main", PROJECT_ROOT / "services" / "user-service")
    prod_mod = _load_service_module(
        "svc_product_main", PROJECT_ROOT / "services" / "product-service"
    )
    order_mod = _load_service_module("svc_order_main", PROJECT_ROOT / "services" / "order-service")

    auth_app = auth_mod.create_app(
        mongo_db=mongo_db,
        redis_override=redis_client,
        redis_key_prefix=redis_prefix,
        jwt_secret_override=os.environ["JWT_SECRET"],
    )
    user_app = user_mod.create_app(mongo_db=mongo_db)
    product_app = prod_mod.create_app(mongo_db=mongo_db)
    order_app = order_mod.create_app(mongo_db=mongo_db)

    transport = InProcessServicesTransport(
        {
            "auth-service:5054": auth_app,
            "user-service:5051": user_app,
            "product-service:5052": product_app,
            "order-service:5053": order_app,
        }
    )

    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        redis_key_prefix=redis_prefix,
        trusted_proxy_networks=[ipaddress.ip_network("127.0.0.0/8")],
        cors_allowed_origins=["https://app.example.com"],
    )
    gateway_app = create_gateway_app(
        cfg,
        redis_client_override=redis_client,
        circuit_breaker_override=RedisCircuitBreaker(),
        routes_config=ROUTES_CONFIG,
        upstream_configs=UPSTREAM_CONFIGS,
        upstream_registry_override=UpstreamRegistry(),
        http_transport_override=transport,
    )

    async with AsyncExitStack() as stack:
        await stack.enter_async_context(LifespanManager(auth_app))
        await stack.enter_async_context(LifespanManager(user_app))
        await stack.enter_async_context(LifespanManager(product_app))
        await stack.enter_async_context(LifespanManager(order_app))
        await stack.enter_async_context(LifespanManager(gateway_app))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gateway_app),
            base_url="http://test-gateway",
            timeout=10.0,
        ) as client:
            yield {
                "client": client,
                "gateway_app": gateway_app,
                "redis": redis_client,
                "redis_prefix": redis_prefix,
                "mongo_db": mongo_db,
            }
