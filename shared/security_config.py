import os
from urllib.parse import urlparse

ALLOWED_ROLES = {"free", "premium", "admin"}

_KNOWN_PLACEHOLDER_EXACT = {
    "mysupersecretkey",
    "secret",
    "changeme",
    "change-me",
    "password",
    "admin",
    "dev-secret",
    "example",
    "test-secret",
}

_KNOWN_PLACEHOLDER_PREFIXES = (
    "replace-with-",
    "change-me",
    "your-",
    "<",
)


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if low in _KNOWN_PLACEHOLDER_EXACT:
        return True
    return any(low.startswith(prefix) for prefix in _KNOWN_PLACEHOLDER_PREFIXES)


def validate_secret(name: str, value: str | None, min_bytes: int = 32) -> str:
    """Fail fast if a secret is missing, empty, a known placeholder, or too short."""
    if value is None or not value.strip():
        raise RuntimeError(f"{name} must be set and non-empty")
    if _is_placeholder(value):
        raise RuntimeError(
            f"{name} must not use a placeholder value; generate a real random secret"
        )
    byte_len = len(value.encode("utf-8"))
    if byte_len < min_bytes:
        raise RuntimeError(f"{name} must be at least {min_bytes} bytes (got {byte_len} bytes)")
    return value


def get_jwt_secret() -> str:
    min_bytes = int(os.getenv("JWT_SECRET_MIN_LENGTH", "32"))
    return validate_secret("JWT_SECRET", os.getenv("JWT_SECRET"), min_bytes=min_bytes)


def get_internal_auth_secret() -> str:
    min_bytes = int(os.getenv("INTERNAL_AUTH_SECRET_MIN_LENGTH", "32"))
    return validate_secret(
        "INTERNAL_AUTH_SECRET", os.getenv("INTERNAL_AUTH_SECRET"), min_bytes=min_bytes
    )


def get_password_pepper() -> str:
    min_bytes = int(os.getenv("PASSWORD_PEPPER_MIN_LENGTH", "16"))
    return validate_secret("PASSWORD_PEPPER", os.getenv("PASSWORD_PEPPER"), min_bytes=min_bytes)


def get_mongo_uri() -> str:
    uri = os.getenv("MONGO_URI")
    if not uri or not uri.strip():
        raise RuntimeError("MONGO_URI must be set")
    parsed = urlparse(uri)
    if not parsed.username or not parsed.password:
        raise RuntimeError("MONGO_URI must include authentication credentials")
    if _is_placeholder(parsed.password):
        raise RuntimeError("MONGO_URI must not use a placeholder password")
    return uri


def get_redis_url() -> str:
    url = os.getenv("REDIS_URL")
    if not url or not url.strip():
        raise RuntimeError("REDIS_URL must be set")
    parsed = urlparse(url)
    if not parsed.password:
        raise RuntimeError("REDIS_URL must include authentication credentials")
    if _is_placeholder(parsed.password):
        raise RuntimeError("REDIS_URL must not use a placeholder password")
    return url
