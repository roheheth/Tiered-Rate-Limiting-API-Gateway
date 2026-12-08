"""Unit tests for fail-fast secret validation, CORS config, security headers, and safe logging."""

from __future__ import annotations

import json
import logging
import os
import secrets

import httpx
import pytest
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings

from shared.log_utils import JsonLogFormatter, sanitize_for_log
from shared.security_config import validate_secret

pytestmark = pytest.mark.unit


def test_secret_validation_rejects_missing_placeholder_and_short():
    with pytest.raises(RuntimeError):
        validate_secret("JWT_SECRET", None)
    with pytest.raises(RuntimeError):
        validate_secret("JWT_SECRET", "   ")
    with pytest.raises(RuntimeError) as exc_info:
        validate_secret("JWT_SECRET", "mySuperSecretKey")
    assert "mySuperSecretKey" not in str(exc_info.value)

    with pytest.raises(RuntimeError) as short_exc:
        validate_secret("JWT_SECRET", "x" * 16, min_bytes=32)
    assert "x" * 16 not in str(short_exc.value)

    good = secrets.token_urlsafe(32)
    assert validate_secret("JWT_SECRET", good) == good


def test_gateway_settings_rejects_wildcard_cors_with_credentials():
    with pytest.raises(RuntimeError, match="wildcard"):
        GatewaySettings(
            jwt_secret=os.environ["JWT_SECRET"],
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            cors_allowed_origins=["*"],
            cors_allow_credentials=True,
        )


def test_log_sanitization_and_json_formatter():
    raw_attack = "alice\r\nFAKE_LOG | Status: 200\x1b[31mRED\x1b[0m"
    cleaned = sanitize_for_log(raw_attack)
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "\x1b" not in cleaned

    fmt = JsonLogFormatter()
    record = logging.LogRecord(
        name="api_gateway",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=cleaned,
        args=(),
        exc_info=None,
    )
    record.extra_fields = {"request_id": "req-1", "path": "/a\nb"}
    parsed = json.loads(fmt.format(record))
    assert parsed["request_id"] == "req-1"
    assert "\n" not in parsed["path"]
    assert "\n" not in parsed["message"]


async def test_security_headers_and_cors_allowlist(gateway_factory):
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        cors_allowed_origins=["https://trusted.example.com"],
        cors_allow_credentials=False,
    )
    app = gateway_factory(settings=cfg)
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        r_health = await c.get("/health", headers={"Origin": "https://trusted.example.com"})
        assert r_health.status_code == 200
        assert r_health.headers.get("x-content-type-options") == "nosniff"
        assert r_health.headers.get("referrer-policy") == "no-referrer"
        assert r_health.headers.get("x-frame-options") == "DENY"
        assert "default-src 'none'" in r_health.headers.get("content-security-policy", "")
        assert r_health.headers.get("access-control-allow-origin") == "https://trusted.example.com"

        r_evil = await c.get("/health", headers={"Origin": "https://evil.example.com"})
        assert "access-control-allow-origin" not in r_evil.headers

        # /auth responses enforce Cache-Control: no-store
        r_auth = await c.post("/auth/login", json={"username": "a", "password": "b"})
        assert r_auth.headers.get("cache-control") == "no-store"
