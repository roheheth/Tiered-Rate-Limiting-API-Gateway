import base64
import hashlib
import hmac
import os
import re
import unicodedata

import bcrypt

from shared.security_config import get_password_pepper

BCRYPT_COST_FACTOR = int(os.getenv("BCRYPT_COST_FACTOR", "12"))
if not (4 <= BCRYPT_COST_FACTOR <= 31):
    raise ValueError("BCRYPT_COST_FACTOR must be between 4 and 31")

PASSWORD_MIN_LENGTH = int(os.getenv("PASSWORD_MIN_LENGTH", "12"))
PASSWORD_MAX_LENGTH = int(os.getenv("PASSWORD_MAX_LENGTH", "128"))

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

_COMMON_PASSWORDS = {
    "password1234",
    "password12345",
    "password123456",
    "123456789012",
    "1234567890123",
    "qwerty123456",
    "admin1234567",
    "letmein12345",
    "welcome12345",
}


def has_control_or_nul(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code == 0 or code < 0x20 or (0x7F <= code <= 0x9F):
            return True
        if unicodedata.category(ch).startswith("C"):
            return True
    return False


def normalize_username(raw: str) -> str:
    return unicodedata.normalize("NFKC", raw).strip().lower()


def validate_username_input(raw: str) -> tuple[str, str]:
    """Validate raw username and return (display_username, normalized_username)."""
    if not isinstance(raw, str) or has_control_or_nul(raw):
        raise ValueError("Username contains invalid control characters")
    nfkc = unicodedata.normalize("NFKC", raw).strip()
    if not _USERNAME_RE.match(nfkc):
        raise ValueError(
            "Username must be 3-32 characters using only letters, digits, '_', '.', or '-'"
        )
    return nfkc, nfkc.lower()


def validate_password_input(raw: str, *, check_common: bool = True) -> str:
    if not isinstance(raw, str) or has_control_or_nul(raw):
        raise ValueError("Password contains invalid control characters")
    if len(raw) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(raw) > PASSWORD_MAX_LENGTH:
        raise ValueError(f"Password must be at most {PASSWORD_MAX_LENGTH} characters")
    if check_common and raw.strip().lower() in _COMMON_PASSWORDS:
        raise ValueError("Password is too common; choose a stronger password")
    return raw


def _prehash_password(password: str, pepper: str) -> bytes:
    """
    HMAC-SHA256 pre-hash + base64 (44 ASCII bytes) avoids bcrypt's 72-byte
    truncation and NUL-byte truncation while keeping all 128 chars significant.
    """
    digest = hmac.new(pepper.encode("utf-8"), password.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest)


def hash_password_v2(password: str, pepper: str | None = None, cost: int | None = None) -> str:
    active_pepper = pepper if pepper is not None else get_password_pepper()
    rounds = cost if cost is not None else BCRYPT_COST_FACTOR
    prehashed = _prehash_password(password, active_pepper)
    return bcrypt.hashpw(prehashed, bcrypt.gensalt(rounds=rounds)).decode("utf-8")


def verify_password_v2(password: str, hashed: str, pepper: str | None = None) -> bool:
    active_pepper = pepper if pepper is not None else get_password_pepper()
    prehashed = _prehash_password(password, active_pepper)
    return bcrypt.checkpw(prehashed, hashed.encode("utf-8"))


def verify_password_v1_legacy(password: str, hashed: str) -> bool:
    """Legacy raw-bcrypt verifier for migrating pre-existing hash_version=1 accounts."""
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
