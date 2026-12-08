import asyncio
import datetime
import hashlib
import os
import secrets
import time
import uuid
from contextlib import asynccontextmanager, suppress
from enum import StrEnum
from typing import Any

import redis.asyncio as redis
from bson import ObjectId
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from motor.motor_asyncio import AsyncIOMotorClient
from password_utils import (
    BCRYPT_COST_FACTOR,
    hash_password_v2,
    normalize_username,
    validate_password_input,
    validate_username_input,
    verify_password_v1_legacy,
    verify_password_v2,
)
from pydantic import BaseModel, ConfigDict, field_validator
from pymongo.errors import DuplicateKeyError

from shared.internal_auth import require_internal_auth
from shared.jwt_utils import (
    create_access_token,
    decode_access_token,
    get_access_token_ttl,
    get_refresh_token_ttl,
)
from shared.log_utils import configure_logging, sanitize_for_log
from shared.mongo_utils import check_mongo_ready, retry_mongo_startup
from shared.security_config import (
    get_jwt_secret,
    get_mongo_uri,
    get_password_pepper,
    get_redis_url,
)

# Fail fast on startup for all required secrets & credentials
MONGO_URI = get_mongo_uri()
JWT_SECRET = get_jwt_secret()
PASSWORD_PEPPER = get_password_pepper()
REDIS_URL = get_redis_url()

DOCS_ENABLED = os.getenv("DOCS_ENABLED", "false").strip().lower() == "true"

# Concurrency cap for CPU-bound bcrypt thread pool work
BCRYPT_MAX_CONCURRENCY = max(1, int(os.getenv("BCRYPT_MAX_CONCURRENCY", str(os.cpu_count() or 4))))
BCRYPT_ACQUIRE_TIMEOUT_SEC = float(os.getenv("BCRYPT_ACQUIRE_TIMEOUT_SEC", "2.0"))

# Login brute-force lockout config
LOGIN_LOCKOUT_THRESHOLD = int(os.getenv("LOGIN_LOCKOUT_THRESHOLD", "5"))
LOGIN_FAILURE_WINDOW_SEC = int(os.getenv("LOGIN_FAILURE_WINDOW_SEC", "300"))
LOGIN_LOCKOUT_BASE_SEC = int(os.getenv("LOGIN_LOCKOUT_BASE_SEC", "30"))
LOGIN_LOCKOUT_MAX_SEC = int(os.getenv("LOGIN_LOCKOUT_MAX_SEC", "900"))
LOGIN_USER_GLOBAL_THRESHOLD = int(os.getenv("LOGIN_USER_GLOBAL_THRESHOLD", "20"))
LOGIN_USER_GLOBAL_LOCK_SEC = int(os.getenv("LOGIN_USER_GLOBAL_LOCK_SEC", "30"))

# Structured JSON logger (routes uvicorn + app logs through shared formatter)
logger = configure_logging("auth-service")

client = AsyncIOMotorClient(MONGO_URI)
db = client.get_default_database()
users_collection = db["users"]
refresh_tokens_collection = db["refresh_tokens"]

REDIS_SOCKET_TIMEOUT_SEC = float(os.getenv("REDIS_SOCKET_TIMEOUT_SEC", "0.5"))
REDIS_CONNECT_TIMEOUT_SEC = float(os.getenv("REDIS_CONNECT_TIMEOUT_SEC", "0.5"))
redis_client = redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_timeout=REDIS_SOCKET_TIMEOUT_SEC,
    socket_connect_timeout=REDIS_CONNECT_TIMEOUT_SEC,
)

_bcrypt_semaphore = asyncio.Semaphore(BCRYPT_MAX_CONCURRENCY)


class Role(StrEnum):
    FREE = "free"
    PREMIUM = "premium"
    ADMIN = "admin"


async def run_bcrypt(fn, *args):
    """Run CPU-heavy bcrypt in a bounded worker thread so the event loop stays responsive."""
    try:
        await asyncio.wait_for(_bcrypt_semaphore.acquire(), timeout=BCRYPT_ACQUIRE_TIMEOUT_SEC)
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service busy; please retry",
            headers={"Retry-After": "1"},
        ) from exc
    try:
        return await asyncio.to_thread(fn, *args)
    finally:
        _bcrypt_semaphore.release()


def _hash_refresh_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _get_auth_client_ip(request: Request) -> str:
    # X-Real-IP is stripped from clients and set exclusively by the gateway
    real_ip = request.headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip
    return request.client.host if (request.client and request.client.host) else "127.0.0.1"


# ======================================
# Pydantic Request Models
# ======================================
class UserRegister(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def _val_username(cls, v: str) -> str:
        validate_username_input(v)
        return v

    @field_validator("password")
    @classmethod
    def _val_password(cls, v: str) -> str:
        return validate_password_input(v, check_common=True)


class UserLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    password: str

    @field_validator("username")
    @classmethod
    def _val_username(cls, v: str) -> str:
        validate_username_input(v)
        return v

    @field_validator("password")
    @classmethod
    def _val_password(cls, v: str) -> str:
        # On login, check length/control bounds (avoid rejecting legacy passwords against new common list)
        return validate_password_input(v, check_common=False)


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str

    @field_validator("refresh_token")
    @classmethod
    def _val_rt(cls, v: str) -> str:
        if not v or len(v) > 512:
            raise ValueError("Invalid refresh token format")
        return v


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str | None = None


class UserRoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role


def create_app(
    *,
    mongo_db: Any = None,
    redis_override: Any = None,
    redis_key_prefix: str = "",
    jwt_secret_override: str | None = None,
    docs_enabled: bool | None = None,
) -> FastAPI:
    """Create a configured auth-service FastAPI app with optional isolated DB/Redis injection."""
    owns_mongo = mongo_db is None
    owns_redis = redis_override is None
    active_db = db if owns_mongo else mongo_db
    active_users = users_collection if owns_mongo else active_db["users"]
    active_refresh = refresh_tokens_collection if owns_mongo else active_db["refresh_tokens"]
    active_redis = redis_client if owns_redis else redis_override
    active_jwt_secret = JWT_SECRET if jwt_secret_override is None else jwt_secret_override
    active_docs = DOCS_ENABLED if docs_enabled is None else docs_enabled
    dummy_hash_holder: list[str] = [""]

    async def _ensure_normalized_usernames_and_indexes() -> None:
        """Backfill normalized usernames safely and fail fast if duplicates already exist."""
        seen: dict[str, list[str]] = {}
        duplicates: dict[str, list[str]] = {}
        cursor = active_users.find({}, {"_id": 1, "username": 1, "username_normalized": 1})
        async for doc in cursor:
            raw_name = doc.get("username", "")
            norm = doc.get("username_normalized") or normalize_username(raw_name)
            seen.setdefault(norm, []).append(str(doc["_id"]))
            if len(seen[norm]) > 1:
                duplicates[norm] = seen[norm]
            elif not doc.get("username_normalized"):
                await active_users.update_one(
                    {"_id": doc["_id"]},
                    {"$set": {"username_normalized": norm}},
                )

        if duplicates:
            raise RuntimeError(
                f"Duplicate normalized usernames detected in auth_db.users: {duplicates}"
            )

        await active_users.create_index("username_normalized", unique=True)
        await active_refresh.create_index("token_hash", unique=True)
        await active_refresh.create_index("family_id")
        await active_refresh.create_index("user_id")
        await active_refresh.create_index("expires_at", expireAfterSeconds=0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        dummy_hash_holder[0] = await asyncio.to_thread(
            hash_password_v2, secrets.token_urlsafe(32), PASSWORD_PEPPER, BCRYPT_COST_FACTOR
        )

        await retry_mongo_startup(
            _ensure_normalized_usernames_and_indexes,
            service_name="auth-service",
        )

        # Optional env-driven initial admin bootstrap (never uses a default password)
        admin_raw = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "").strip()
        admin_password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
        if admin_raw and admin_password:
            display_admin, norm_admin = validate_username_input(admin_raw)
            validate_password_input(admin_password, check_common=False)

            async def _bootstrap_admin() -> None:
                existing = await active_users.find_one({"username_normalized": norm_admin})
                if not existing:
                    hashed = await asyncio.to_thread(
                        hash_password_v2, admin_password, PASSWORD_PEPPER, BCRYPT_COST_FACTOR
                    )
                    await active_users.insert_one(
                        {
                            "username": display_admin,
                            "username_normalized": norm_admin,
                            "password": hashed,
                            "hash_version": 2,
                            "role": Role.ADMIN.value,
                            "tokens_valid_after": 0.0,
                        }
                    )
                    logger.info(
                        f"Bootstrapped initial admin user '{sanitize_for_log(display_admin)}'"
                    )

            await retry_mongo_startup(_bootstrap_admin, service_name="auth-service-bootstrap")

        try:
            yield
        finally:
            if owns_redis:
                await active_redis.aclose()
            if owns_mongo:
                client.close()

    app_inst = FastAPI(
        docs_url="/docs" if active_docs else None,
        redoc_url="/redoc" if active_docs else None,
        openapi_url="/openapi.json" if active_docs else None,
        lifespan=lifespan,
    )

    @app_inst.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        # Strip 'input' so passwords or overly long payloads are never reflected back
        sanitized = [{k: v for k, v in err.items() if k != "input"} for err in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(sanitized)})

    async def _verify_bearer_and_revocation(request: Request) -> dict:
        auth_header = request.headers.get("authorization")
        if not auth_header:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        parts = auth_header.split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        try:
            decoded = decode_access_token(parts[1], secret=active_jwt_secret)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            ) from exc

        jti = str(decoded["jti"])
        user_id = str(decoded["sub"])
        try:
            deny_val, cutoff_val = await active_redis.mget(
                f"{redis_key_prefix}jwt:deny:{jti}",
                f"{redis_key_prefix}user:tokens_valid_after:{user_id}",
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication verification unavailable",
                headers={"Retry-After": "5"},
            ) from exc

        if deny_val is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        if cutoff_val is not None and float(decoded["iat"]) < float(cutoff_val):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        return decoded

    async def require_admin(request: Request, _internal=Depends(require_internal_auth)):
        decoded = await _verify_bearer_and_revocation(request)
        user_id = str(decoded["sub"])
        if not ObjectId.is_valid(user_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        db_user = await active_users.find_one({"_id": ObjectId(user_id)})
        if not db_user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )
        if db_user.get("role") != Role.ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required",
            )
        return db_user

    async def _issue_token_pair(
        user_id: str, username: str, role: str, family_id: str | None = None
    ) -> dict:
        access_ttl = get_access_token_ttl()
        refresh_ttl = get_refresh_token_ttl()
        access_token, _ = create_access_token(
            user_id=user_id,
            username=username,
            role=role,
            ttl_seconds=access_ttl,
            secret=active_jwt_secret,
        )

        raw_refresh = secrets.token_urlsafe(48)
        now_dt = datetime.datetime.now(datetime.UTC)
        fam = family_id or str(uuid.uuid4())
        await active_refresh.insert_one(
            {
                "token_hash": _hash_refresh_token(raw_refresh),
                "user_id": user_id,
                "family_id": fam,
                "used": False,
                "revoked": False,
                "created_at": now_dt,
                "created_at_ts": time.time(),
                "expires_at": now_dt + datetime.timedelta(seconds=refresh_ttl),
            }
        )

        return {
            "token": access_token,
            "access_token": access_token,
            "refresh_token": raw_refresh,
            "token_type": "bearer",
            "expires_in": access_ttl,
        }

    async def _invalidate_user_sessions(user_id: str) -> float:
        """Set tokens_valid_after cutoff in Redis + MongoDB and revoke refresh token families."""
        cutoff = time.time()
        access_ttl = get_access_token_ttl()
        await active_users.update_one(
            {"_id": ObjectId(user_id)},
            {"$set": {"tokens_valid_after": cutoff}},
        )
        await active_refresh.update_many(
            {"user_id": user_id, "revoked": False},
            {"$set": {"revoked": True}},
        )
        try:
            await active_redis.setex(
                f"{redis_key_prefix}user:tokens_valid_after:{user_id}",
                access_ttl + 60,
                str(cutoff),
            )
        except Exception as exc:
            logger.error(f"Failed setting Redis tokens_valid_after: {sanitize_for_log(exc)}")
        return cutoff

    async def _check_login_lockout(client_ip: str, norm_username: str) -> int | None:
        ip_user_lock_key = f"{redis_key_prefix}login_lock:ip_user:{client_ip}:{norm_username}"
        user_lock_key = f"{redis_key_prefix}login_lock:user:{norm_username}"
        try:
            ttl1, ttl2 = await asyncio.gather(
                active_redis.ttl(ip_user_lock_key),
                active_redis.ttl(user_lock_key),
            )
            max_ttl = max(ttl1 or 0, ttl2 or 0)
            return max_ttl if max_ttl > 0 else None
        except Exception:
            return None

    async def _record_login_failure(client_ip: str, norm_username: str) -> int | None:
        """
        Track failed login attempts equally for known and unknown usernames.
        Returns Retry-After seconds if lockout threshold was crossed, else None.
        """
        ip_user_fail_key = f"{redis_key_prefix}login_fail:ip_user:{client_ip}:{norm_username}"
        ip_user_lock_key = f"{redis_key_prefix}login_lock:ip_user:{client_ip}:{norm_username}"
        ip_user_strikes_key = f"{redis_key_prefix}login_strikes:ip_user:{client_ip}:{norm_username}"
        user_fail_key = f"{redis_key_prefix}login_fail:user:{norm_username}"
        user_lock_key = f"{redis_key_prefix}login_lock:user:{norm_username}"

        try:
            fail_count = await active_redis.incr(ip_user_fail_key)
            if fail_count == 1:
                await active_redis.expire(ip_user_fail_key, LOGIN_FAILURE_WINDOW_SEC)

            user_fail_count = await active_redis.incr(user_fail_key)
            if user_fail_count == 1:
                await active_redis.expire(user_fail_key, LOGIN_FAILURE_WINDOW_SEC)

            lock_sec: int | None = None
            if fail_count >= LOGIN_LOCKOUT_THRESHOLD:
                strikes = await active_redis.incr(ip_user_strikes_key)
                await active_redis.expire(ip_user_strikes_key, LOGIN_LOCKOUT_MAX_SEC * 2)
                backoff = min(LOGIN_LOCKOUT_MAX_SEC, LOGIN_LOCKOUT_BASE_SEC * (2 ** (strikes - 1)))
                await active_redis.setex(ip_user_lock_key, int(backoff), "1")
                await active_redis.delete(ip_user_fail_key)
                lock_sec = int(backoff)

            if user_fail_count >= LOGIN_USER_GLOBAL_THRESHOLD:
                await active_redis.setex(user_lock_key, LOGIN_USER_GLOBAL_LOCK_SEC, "1")
                await active_redis.delete(user_fail_key)
                lock_sec = max(lock_sec or 0, LOGIN_USER_GLOBAL_LOCK_SEC)

            return lock_sec
        except Exception as exc:
            logger.error(f"Failed recording login failure: {sanitize_for_log(exc)}")
            return None

    async def _reset_login_failures(client_ip: str, norm_username: str) -> None:
        with suppress(Exception):
            await active_redis.delete(
                f"{redis_key_prefix}login_fail:ip_user:{client_ip}:{norm_username}",
                f"{redis_key_prefix}login_lock:ip_user:{client_ip}:{norm_username}",
                f"{redis_key_prefix}login_strikes:ip_user:{client_ip}:{norm_username}",
                f"{redis_key_prefix}login_fail:user:{norm_username}",
                f"{redis_key_prefix}login_lock:user:{norm_username}",
            )

    @app_inst.get("/health")
    @app_inst.get("/health/live")
    async def health():
        return {"status": "ok", "service": "auth-service"}

    @app_inst.get("/health/ready")
    async def health_ready():
        if owns_mongo:
            mongo_ok = await check_mongo_ready(client)
        else:
            try:
                await active_db.command("ping")
                mongo_ok = True
            except Exception:
                mongo_ok = False
        try:
            await active_redis.ping()
            redis_ok = True
        except Exception:
            redis_ok = False
        if not mongo_ok or not redis_ok:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "service": "auth-service",
                    "mongodb": "ok" if mongo_ok else "unavailable",
                    "redis": "ok" if redis_ok else "unavailable",
                },
            )
        return {"status": "ready", "service": "auth-service", "mongodb": "ok", "redis": "ok"}

    @app_inst.post("/register", status_code=status.HTTP_201_CREATED)
    async def register(user: UserRegister, _internal=Depends(require_internal_auth)):
        display_username, norm_username = validate_username_input(user.username)
        hashed_pwd = await run_bcrypt(
            hash_password_v2, user.password, PASSWORD_PEPPER, BCRYPT_COST_FACTOR
        )

        new_user = {
            "username": display_username,
            "username_normalized": norm_username,
            "password": hashed_pwd,
            "hash_version": 2,
            "role": Role.FREE.value,
            "tokens_valid_after": 0.0,
        }
        try:
            result = await active_users.insert_one(new_user)
        except DuplicateKeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already registered",
            ) from exc

        return {
            "message": "User registered successfully",
            "id": str(result.inserted_id),
            "username": display_username,
            "role": Role.FREE.value,
        }

    @app_inst.post("/login")
    async def login(request: Request, user: UserLogin, _internal=Depends(require_internal_auth)):
        _, norm_username = validate_username_input(user.username)
        client_ip = _get_auth_client_ip(request)

        locked_ttl = await _check_login_lockout(client_ip, norm_username)
        if locked_ttl is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(locked_ttl)},
            )

        db_user = await active_users.find_one({"username_normalized": norm_username})

        if db_user:
            hash_version = db_user.get("hash_version", 1)
            if hash_version == 1:
                password_ok = await run_bcrypt(
                    verify_password_v1_legacy, user.password, db_user["password"]
                )
            else:
                password_ok = await run_bcrypt(
                    verify_password_v2, user.password, db_user["password"], PASSWORD_PEPPER
                )
        else:
            # Equalize timing for unknown usernames using dummy hash of same cost/scheme
            await run_bcrypt(
                verify_password_v2, user.password, dummy_hash_holder[0], PASSWORD_PEPPER
            )
            password_ok = False

        if not db_user or not password_ok:
            logger.warning(
                f"Failed login attempt | IP: {sanitize_for_log(client_ip)} | User: {sanitize_for_log(norm_username)}"
            )
            lock_sec = await _record_login_failure(client_ip, norm_username)
            if lock_sec is not None:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed login attempts. Try again later.",
                    headers={"Retry-After": str(lock_sec)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )

        await _reset_login_failures(client_ip, norm_username)

        # Transparently upgrade legacy hash_version=1 accounts on successful login
        if db_user.get("hash_version", 1) == 1:
            upgraded_hash = await run_bcrypt(
                hash_password_v2, user.password, PASSWORD_PEPPER, BCRYPT_COST_FACTOR
            )
            await active_users.update_one(
                {"_id": db_user["_id"]},
                {"$set": {"password": upgraded_hash, "hash_version": 2}},
            )

        return await _issue_token_pair(
            user_id=str(db_user["_id"]),
            username=db_user["username"],
            role=db_user["role"],
        )

    @app_inst.post("/refresh")
    async def refresh_tokens(body: RefreshRequest, _internal=Depends(require_internal_auth)):
        token_hash = _hash_refresh_token(body.refresh_token)
        now_dt = datetime.datetime.now(datetime.UTC)

        existing = await active_refresh.find_one({"token_hash": token_hash})
        if not existing:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        expires_at = existing["expires_at"]
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=datetime.UTC)
        if existing.get("revoked") or expires_at <= now_dt:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        # Atomic rotation with reuse detection
        rotated = await active_refresh.find_one_and_update(
            {"_id": existing["_id"], "used": False, "revoked": False},
            {"$set": {"used": True, "used_at": now_dt}},
        )
        if rotated is None:
            # Refresh token reuse detected -> revoke entire token family!
            await active_refresh.update_many(
                {"family_id": existing["family_id"]},
                {"$set": {"revoked": True}},
            )
            logger.error(
                f"Refresh token reuse detected; revoked family {sanitize_for_log(existing['family_id'])}"
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        user_id = existing["user_id"]
        if not ObjectId.is_valid(user_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        db_user = await active_users.find_one({"_id": ObjectId(user_id)})
        if not db_user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        user_cutoff = float(db_user.get("tokens_valid_after", 0.0))
        if float(existing.get("created_at_ts", 0.0)) < user_cutoff:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired refresh token",
                headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
            )

        return await _issue_token_pair(
            user_id=str(db_user["_id"]),
            username=db_user["username"],
            role=db_user["role"],
            family_id=existing["family_id"],
        )

    @app_inst.post("/logout")
    async def logout(
        request: Request,
        body: LogoutRequest | None = None,
        _internal=Depends(require_internal_auth),
    ):
        decoded = await _verify_bearer_and_revocation(request)
        jti = str(decoded["jti"])
        remaining_ttl = max(1, int(float(decoded["exp"]) - time.time()))
        try:
            await active_redis.setex(f"{redis_key_prefix}jwt:deny:{jti}", remaining_ttl, "1")
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Revocation service unavailable",
                headers={"Retry-After": "5"},
            ) from exc

        if body and body.refresh_token:
            rt_doc = await active_refresh.find_one(
                {
                    "token_hash": _hash_refresh_token(body.refresh_token),
                    "user_id": str(decoded["sub"]),
                }
            )
            if rt_doc:
                await active_refresh.update_many(
                    {"family_id": rt_doc["family_id"]},
                    {"$set": {"revoked": True}},
                )

        return {"message": "Logged out successfully"}

    @app_inst.post("/logout-all")
    async def logout_all(request: Request, _internal=Depends(require_internal_auth)):
        decoded = await _verify_bearer_and_revocation(request)
        user_id = str(decoded["sub"])
        await _invalidate_user_sessions(user_id)
        return {"message": "All sessions revoked"}

    @app_inst.get("/users")
    async def list_users(_admin=Depends(require_admin)):
        cursor = active_users.find({}, {"password": 0})
        users = []
        async for doc in cursor:
            users.append(
                {
                    "id": str(doc["_id"]),
                    "username": doc["username"],
                    "role": doc["role"],
                }
            )
        return {"users": users}

    @app_inst.patch("/users/{user_id}/role")
    async def update_user_role(user_id: str, body: UserRoleUpdate, _admin=Depends(require_admin)):
        if not ObjectId.is_valid(user_id):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid user ID format",
            )

        result = await active_users.update_one(
            {"_id": ObjectId(user_id)},
            {"$set": {"role": body.role.value}},
        )
        if result.matched_count == 0:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )

        # Immediately invalidate existing tokens & refresh sessions for the user
        await _invalidate_user_sessions(user_id)

        return {
            "message": "User role updated successfully",
            "id": user_id,
            "role": body.role.value,
        }

    return app_inst


app = create_app()
