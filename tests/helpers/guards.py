"""Safety guards preventing tests from ever wiping production Redis or MongoDB state."""

from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

_DEFAULT_ALLOWED_REDIS_HOSTS = {"127.0.0.1", "localhost", "::1", "redis", "test-redis"}
_FORBIDDEN_MONGO_DBS = {"auth_db", "user_db", "product_db", "order_db", "admin", "local", "config"}


def _allowed_redis_hosts(extra_hosts: set[str] | None = None) -> set[str]:
    env_extra = {
        h.strip().lower()
        for h in os.getenv("TEST_REDIS_HOST_ALLOWLIST", "").split(",")
        if h.strip()
    }
    return (
        _DEFAULT_ALLOWED_REDIS_HOSTS
        | env_extra
        | ({h.lower() for h in extra_hosts} if extra_hosts else set())
    )


def assert_safe_test_redis(url: str, *, allow_hosts: set[str] | None = None) -> tuple[str, int]:
    """
    Validate that a Redis URL points to an allowlisted host AND a dedicated non-zero test DB.
    Raises RuntimeError on any unsafe configuration (e.g., prod host or DB 0).
    """
    if not url or not url.strip():
        raise RuntimeError("Refusing Redis test cleanup: REDIS URL is empty")
    parsed = urlparse(url)
    if parsed.scheme not in ("redis", "rediss"):
        raise RuntimeError(f"Refusing Redis test cleanup: unsupported scheme {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if host not in _allowed_redis_hosts(allow_hosts):
        raise RuntimeError(f"Refusing Redis test cleanup: host {host!r} is not in test allowlist")

    raw_path = (parsed.path or "").lstrip("/")
    if not raw_path:
        db_num = 0
    else:
        try:
            db_num = int(raw_path.split("/")[0])
        except ValueError as exc:
            raise RuntimeError(
                f"Refusing Redis test cleanup: invalid DB index {parsed.path!r}"
            ) from exc

    if db_num <= 0:
        raise RuntimeError(
            f"Refusing Redis test cleanup on DB {db_num}: tests must use a dedicated non-zero DB (e.g. /15)"
        )
    return host, db_num


async def safe_cleanup_redis_prefix(
    redis_client: Any,
    url: str,
    prefix: str,
    *,
    allow_hosts: set[str] | None = None,
) -> int:
    """Safely remove only keys matching a non-empty test prefix using SCAN + DEL (never FLUSHDB)."""
    assert_safe_test_redis(url, allow_hosts=allow_hosts)
    clean_prefix = (prefix or "").strip()
    if not clean_prefix or clean_prefix == "*":
        raise RuntimeError("Refusing Redis test cleanup without a specific non-empty key prefix")

    deleted = 0
    cursor = 0
    pattern = f"{clean_prefix}*"
    while True:
        cursor, keys = await redis_client.scan(cursor=cursor, match=pattern, count=200)
        if keys:
            deleted += int(await redis_client.delete(*keys))
        if cursor == 0:
            break
    return deleted


def assert_safe_test_mongo(db_name: str) -> str:
    """
    Validate that a MongoDB database name is explicitly scoped to tests (`gw_test_*`).
    Raises RuntimeError for any production/system DB name.
    """
    clean = (db_name or "").strip()
    if not clean or clean.lower() in _FORBIDDEN_MONGO_DBS:
        raise RuntimeError(f"Refusing MongoDB test cleanup on protected database {clean!r}")
    if not clean.startswith("gw_test_"):
        raise RuntimeError(
            f"Refusing MongoDB test cleanup on non-test database {clean!r} (must start with 'gw_test_')"
        )
    return clean


async def safe_drop_test_mongo_db(mongo_client: Any, db_name: str) -> None:
    """Drop an ephemeral test MongoDB database only after passing assert_safe_test_mongo."""
    safe_name = assert_safe_test_mongo(db_name)
    await mongo_client.drop_database(safe_name)
