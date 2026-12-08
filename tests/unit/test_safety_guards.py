"""Unit tests proving Redis and MongoDB cleanup safety guards block unsafe targets."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from tests.helpers.guards import (
    assert_safe_test_mongo,
    assert_safe_test_redis,
    safe_cleanup_redis_prefix,
    safe_drop_test_mongo_db,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://127.0.0.1:6379/15",
        "redis://:secret@127.0.0.1:6379/0",
        "redis://:secret@127.0.0.1:6379",
        "redis://:secret@prod-redis.internal:6379/15",
        "redis://:secret@10.0.1.25:6379/15",
        "redis://:secret@127.0.0.1:6379/abc",
    ],
)
def test_assert_safe_test_redis_refuses_prod_and_db0(bad_url: str):
    with pytest.raises(RuntimeError):
        assert_safe_test_redis(bad_url)


@pytest.mark.parametrize(
    "good_url,expected",
    [
        ("redis://:secret@127.0.0.1:6379/15", ("127.0.0.1", 15)),
        ("redis://:secret@localhost:6379/2", ("localhost", 2)),
        ("redis://:secret@redis:6379/15", ("redis", 15)),
        ("rediss://:secret@test-redis:6380/9", ("test-redis", 9)),
    ],
)
def test_assert_safe_test_redis_accepts_dedicated_test_db(good_url: str, expected: tuple[str, int]):
    assert assert_safe_test_redis(good_url) == expected


async def test_safe_cleanup_redis_prefix_refuses_empty_or_wildcard_prefix():
    mock_redis = AsyncMock()
    url = "redis://:secret@127.0.0.1:6379/15"

    for bad_prefix in ("", "   ", "*"):
        with pytest.raises(RuntimeError):
            await safe_cleanup_redis_prefix(mock_redis, url, bad_prefix)

    assert not mock_redis.scan.called
    assert not mock_redis.delete.called


@pytest.mark.parametrize(
    "bad_db",
    ["", "auth_db", "user_db", "product_db", "order_db", "admin", "local", "config", "custom_prod"],
)
def test_assert_safe_test_mongo_refuses_non_test_databases(bad_db: str):
    with pytest.raises(RuntimeError):
        assert_safe_test_mongo(bad_db)


async def test_safe_drop_test_mongo_db_drops_only_gw_test_prefix():
    mock_client = AsyncMock()
    with pytest.raises(RuntimeError):
        await safe_drop_test_mongo_db(mock_client, "auth_db")
    mock_client.drop_database.assert_not_called()

    await safe_drop_test_mongo_db(mock_client, "gw_test_unit_abc")
    mock_client.drop_database.assert_awaited_once_with("gw_test_unit_abc")
