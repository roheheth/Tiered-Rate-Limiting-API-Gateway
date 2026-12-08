"""Unit & negative-mode tests for JWT utilities, authentication, RBAC, and identity header safety."""

from __future__ import annotations

import datetime
import os
import secrets
import uuid

import httpx
import jwt
import pytest
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings
from freezegun import freeze_time

from shared.jwt_utils import create_access_token, decode_access_token

pytestmark = pytest.mark.unit


def _test_secret() -> str:
    return os.environ["JWT_SECRET"]


def _make_token(
    *,
    sub: str = "u-1",
    role: str = "free",
    secret: str | None = None,
    ttl_seconds: int = 300,
    extra: dict | None = None,
) -> tuple[str, str]:
    tok, claims = create_access_token(
        user_id=sub,
        username="tester",
        role=role,
        ttl_seconds=ttl_seconds,
        secret=secret or _test_secret(),
    )
    jti = str(claims["jti"])
    if extra is None:
        return tok, jti
    now = datetime.datetime.now(datetime.UTC)
    payload = {
        "sub": sub,
        "username": "tester",
        "role": role,
        "jti": jti,
        "type": "access",
        "iat": now,
        "nbf": now,
        "exp": now + datetime.timedelta(seconds=ttl_seconds),
        **extra,
    }
    return jwt.encode(payload, secret or _test_secret(), algorithm="HS256"), jti


def test_jwt_create_and_decode_valid_and_negative_claims():
    secret = secrets.token_urlsafe(48)
    tok, claims = create_access_token("u1", "alice", "premium", ttl_seconds=120, secret=secret)
    decoded = decode_access_token(tok, secret=secret)
    assert decoded["sub"] == "u1"
    assert decoded["role"] == "premium"
    assert decoded["jti"] == claims["jti"]
    assert decoded["iss"] == claims["iss"]
    assert decoded["aud"] == claims["aud"]

    # Wrong key -> fails
    with pytest.raises(jwt.InvalidSignatureError):
        decode_access_token(tok, secret=secrets.token_urlsafe(48))

    # Wrong issuer / audience -> fails
    with pytest.raises(jwt.InvalidIssuerError):
        decode_access_token(tok, secret=secret, issuer="wrong-issuer")
    with pytest.raises(jwt.InvalidAudienceError):
        decode_access_token(tok, secret=secret, audience="wrong-aud")

    # Wrong role -> fails
    now = datetime.datetime.now(datetime.UTC)
    bad_role = jwt.encode(
        {
            "sub": "u1",
            "role": "superuser",
            "iss": claims["iss"],
            "aud": claims["aud"],
            "jti": "j1",
            "iat": now.timestamp(),
            "exp": (now + datetime.timedelta(minutes=5)).timestamp(),
        },
        secret,
        algorithm="HS256",
    )
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(bad_role, secret=secret)

    # Unsigned alg=none (otherwise carrying valid claims iss/aud/sub/exp/iat/jti) -> fails
    alg_none = jwt.encode(
        {
            "sub": "u1",
            "role": "admin",
            "iss": claims["iss"],
            "aud": claims["aud"],
            "jti": "j2",
            "type": "access",
            "iat": now,
            "nbf": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        "",
        algorithm="none",
    )
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(alg_none, secret=secret)

    # Expired under freezegun -> fails
    with freeze_time("2026-01-01 00:00:00") as frozen:
        short_tok, _ = create_access_token("u1", "alice", "free", ttl_seconds=10, secret=secret)
        frozen.tick(25)
        with pytest.raises(jwt.ExpiredSignatureError):
            decode_access_token(short_tok, secret=secret)


@pytest.mark.parametrize(
    "auth_header",
    [
        None,
        "",
        "   ",
        "Basic dXNlcjpwYXNz",
        "Token abcdef",
        "Bearer",
        "Bearer ",
        "Bearer a b",
        "Bearer  double-space",
        b"Bearer foo\xe9bar",
        "Bearer not-a-jwt",
    ],
)
async def test_gateway_rejects_missing_or_malformed_auth_headers_401(
    gateway_factory, fake_upstream, auth_header: bytes | str | None
):
    app = gateway_factory()
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        headers: dict[str, str] | list[tuple[bytes, bytes]]
        if isinstance(auth_header, bytes):
            headers = [(b"authorization", auth_header)]
        elif auth_header is not None:
            headers = {"Authorization": auth_header}
        else:
            headers = {}
        res = await c.get("/api/orders", headers=headers)

    assert res.status_code == 401
    assert "www-authenticate" in res.headers
    assert res.headers["www-authenticate"].startswith("Bearer")
    assert "request_id" in res.json()
    assert len(fake_upstream.received_requests) == 0


async def test_gateway_rejects_bad_jwt_variants_with_zero_upstream_calls(
    gateway_factory, fake_upstream
):
    secret = _test_secret()
    wrong_secret = secrets.token_urlsafe(48)
    now = datetime.datetime.now(datetime.UTC)

    expired_tok = jwt.encode(
        {
            "sub": "u1",
            "username": "a",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "type": "access",
            "iat": now - datetime.timedelta(minutes=10),
            "nbf": now - datetime.timedelta(minutes=10),
            "exp": now - datetime.timedelta(seconds=5),
        },
        secret,
        algorithm="HS256",
    )
    future_nbf = jwt.encode(
        {
            "sub": "u1",
            "username": "a",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "type": "access",
            "iat": now,
            "nbf": now + datetime.timedelta(hours=1),
            "exp": now + datetime.timedelta(hours=2),
        },
        secret,
        algorithm="HS256",
    )
    wrong_sig, _ = _make_token(secret=wrong_secret)
    alg_none = jwt.encode(
        {
            "sub": "u1",
            "username": "a",
            "role": "admin",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "type": "access",
            "iat": now,
            "nbf": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        "",
        algorithm="none",
    )
    refresh_type, _ = _make_token(extra={"type": "refresh"})
    valid_tok, _ = _make_token()
    h, p, s = valid_tok.split(".")
    tampered_tok = f"{h}.{p}.{'A' if s[0] != 'A' else 'B'}{s[1:]}"
    tampered_payload = f"{h}.{'A' if p[0] != 'A' else 'B'}{p[1:]}.{s}"
    missing_jti = jwt.encode(
        {
            "sub": "u1",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "iat": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    missing_exp = jwt.encode(
        {
            "sub": "u1",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "iat": now,
        },
        secret,
        algorithm="HS256",
    )
    missing_sub = jwt.encode(
        {
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    empty_sub = jwt.encode(
        {
            "sub": "   ",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    non_string_sub = jwt.encode(
        {
            "sub": 12345,
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        secret,
        algorithm="HS256",
    )
    wrong_alg_hs512 = jwt.encode(
        {
            "sub": "u1",
            "role": "free",
            "iss": "custom-api-gateway",
            "aud": "api-gateway-clients",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=5),
        },
        secret,
        algorithm="HS512",
    )

    app = gateway_factory()
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        for bad_tok in (
            expired_tok,
            future_nbf,
            wrong_sig,
            alg_none,
            wrong_alg_hs512,
            refresh_type,
            tampered_tok,
            tampered_payload,
            missing_jti,
            missing_exp,
            missing_sub,
            empty_sub,
            non_string_sub,
        ):
            res = await c.get("/api/orders", headers={"Authorization": f"Bearer {bad_tok}"})
            assert res.status_code == 401
            assert res.headers.get("www-authenticate") == 'Bearer error="invalid_token"'
            assert secret not in res.text
            assert "traceback" not in res.text.lower()

    assert len(fake_upstream.received_requests) == 0


async def test_gateway_rejects_denylisted_and_pre_cutoff_tokens(
    gateway_factory, fake_redis, fake_upstream
):
    with freeze_time("2026-03-01 10:00:00") as frozen:
        tok1, jti1 = _make_token(sub="user-42", role="free")
        tok2, _jti2 = _make_token(sub="user-99", role="free")

        # Denylist jti1 in FakeRedis
        await fake_redis.setex(f"unit:jwt:deny:{jti1}", 120, "1")
        # Set cutoff for user-99 AFTER tok2.iat
        frozen.tick(5)
        await fake_redis.setex(
            "unit:user:tokens_valid_after:user-99",
            120,
            str(datetime.datetime.now(datetime.UTC).timestamp()),
        )
        frozen.tick(1)
        tok2_fresh, _ = _make_token(sub="user-99", role="free")

        cfg = GatewaySettings(
            jwt_secret=_test_secret(),
            internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
            redis_key_prefix="unit:",
        )
        app = gateway_factory(settings=cfg)
        async with (
            LifespanManager(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
        ):
            r_deny = await c.get("/api/orders", headers={"Authorization": f"Bearer {tok1}"})
            assert r_deny.status_code == 401

            r_cut = await c.get("/api/orders", headers={"Authorization": f"Bearer {tok2}"})
            assert r_cut.status_code == 401
            assert len(fake_upstream.received_requests) == 0

            # Fresh token issued after cutoff succeeds and reaches upstream with clean identity headers
            r_ok = await c.get("/api/orders", headers={"Authorization": f"Bearer {tok2_fresh}"})
            assert r_ok.status_code == 200
            assert len(fake_upstream.received_requests) == 1


async def test_rbac_403_and_identity_header_spoofing_stripped(gateway_factory, fake_upstream):
    free_tok, _ = _make_token(sub="free-user-7", role="free")
    app = gateway_factory()
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        # 1. Free user hits admin-only GET /auth/users and POST /api/products -> 403, no WWW-Authenticate
        for method, path in (("GET", "/auth/users"), ("POST", "/api/products")):
            r_forb = await c.request(
                method,
                path,
                headers={"Authorization": f"Bearer {free_tok}"},
                json={"name": "Widget"} if method == "POST" else None,
            )
            assert r_forb.status_code == 403
            assert "www-authenticate" not in r_forb.headers
        assert len(fake_upstream.received_requests) == 0

        # 2. External spoofed X-User-* / X-Internal-Auth / X-Gateway-* headers stripped & overwritten
        r_prot = await c.get(
            "/api/orders",
            headers={
                "Authorization": f"Bearer {free_tok}",
                "X-User-Id": "evil-admin",
                "X-User-Role": "admin",
                "X-User-Custom": "forged",
                "X-Gateway-Bypass": "1",
                "X-Internal-Auth": "forged-secret",
                "X-Real-Ip": "1.2.3.4",
            },
        )
        assert r_prot.status_code == 200
        sent_hdrs = {k.lower(): v for k, v in fake_upstream.received_requests[-1]["headers"]}
        assert sent_hdrs["x-user-id"] == "free-user-7"
        assert sent_hdrs["x-user-role"] == "free"
        assert "x-user-custom" not in sent_hdrs
        assert "x-gateway-bypass" not in sent_hdrs
        assert sent_hdrs["x-internal-auth"] == os.environ["INTERNAL_AUTH_SECRET"]

        # 3. Public route strips spoofed identity headers instead of passing them upstream
        r_pub = await c.get(
            "/api/users",
            headers={
                "X-User-Id": "forged-public",
                "X-User-Role": "admin",
                "X-Gateway-Admin": "true",
            },
        )
        assert r_pub.status_code == 200
        pub_hdrs = {k.lower(): v for k, v in fake_upstream.received_requests[-1]["headers"]}
        assert "x-user-id" not in pub_hdrs
        assert "x-user-role" not in pub_hdrs
        assert "x-gateway-admin" not in pub_hdrs
