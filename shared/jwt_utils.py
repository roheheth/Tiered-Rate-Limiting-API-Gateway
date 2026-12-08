import os
import time
import uuid

import jwt

from shared.security_config import ALLOWED_ROLES, get_jwt_secret

JWT_ALGORITHM = "HS256"


def get_jwt_issuer() -> str:
    return os.getenv("JWT_ISSUER", "custom-api-gateway").strip()


def get_jwt_audience() -> str:
    return os.getenv("JWT_AUDIENCE", "api-gateway-clients").strip()


def get_access_token_ttl() -> int:
    val = int(os.getenv("JWT_ACCESS_TOKEN_TTL_SECONDS", "900"))
    if val <= 0:
        raise ValueError("JWT_ACCESS_TOKEN_TTL_SECONDS must be > 0")
    return val


def get_refresh_token_ttl() -> int:
    val = int(os.getenv("JWT_REFRESH_TOKEN_TTL_SECONDS", "604800"))
    if val <= 0:
        raise ValueError("JWT_REFRESH_TOKEN_TTL_SECONDS must be > 0")
    return val


def get_jwt_leeway() -> int:
    val = int(os.getenv("JWT_CLOCK_LEEWAY_SECONDS", "5"))
    if val < 0 or val > 30:
        raise ValueError("JWT_CLOCK_LEEWAY_SECONDS must be between 0 and 30")
    return val


def create_access_token(
    user_id: str,
    username: str,
    role: str,
    *,
    ttl_seconds: int | None = None,
    secret: str | None = None,
    issuer: str | None = None,
    audience: str | None = None,
) -> tuple[str, dict]:
    """Issue a signed HS256 JWT access token with all required security claims."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a non-empty string")
    if role not in ALLOWED_ROLES:
        raise ValueError(f"Unsupported role: {role}")

    signing_key = secret if secret is not None else get_jwt_secret()
    ttl = ttl_seconds if ttl_seconds is not None else get_access_token_ttl()
    iss = issuer if issuer is not None else get_jwt_issuer()
    aud = audience if audience is not None else get_jwt_audience()

    now = time.time()
    payload = {
        "sub": user_id,
        "id": user_id,
        "username": username,
        "role": role,
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + ttl,
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, signing_key, algorithm=JWT_ALGORITHM)
    return token, payload


def decode_access_token(
    token: str,
    *,
    secret: str | None = None,
    issuer: str | None = None,
    audience: str | None = None,
    leeway: int | None = None,
) -> dict:
    """
    Validate an HS256 JWT access token with pinned algorithm, required claims,
    issuer/audience checks, and strict sub/jti/role validation.
    """
    if not token or not isinstance(token, str):
        raise ValueError("Empty token")

    # Explicitly reject alg:none or non-HS256 headers before verification
    header = jwt.get_unverified_header(token)
    if header.get("alg") != JWT_ALGORITHM:
        raise jwt.InvalidAlgorithmError("Unexpected token algorithm")

    signing_key = secret if secret is not None else get_jwt_secret()
    iss = issuer if issuer is not None else get_jwt_issuer()
    aud = audience if audience is not None else get_jwt_audience()
    clock_leeway = leeway if leeway is not None else get_jwt_leeway()

    decoded = jwt.decode(
        token,
        signing_key,
        algorithms=[JWT_ALGORITHM],
        issuer=iss,
        audience=aud,
        leeway=clock_leeway,
        options={"require": ["exp", "sub", "iat", "iss", "aud", "jti"]},
    )

    sub = decoded.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise jwt.InvalidTokenError("Invalid sub claim")

    jti = decoded.get("jti")
    if not isinstance(jti, str) or not jti.strip():
        raise jwt.InvalidTokenError("Invalid jti claim")

    iat = decoded.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool):
        raise jwt.InvalidTokenError("Invalid iat claim")

    if decoded.get("role") not in ALLOWED_ROLES:
        raise jwt.InvalidTokenError("Invalid role claim")

    return decoded
