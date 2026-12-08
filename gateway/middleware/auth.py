from collections.abc import MutableMapping
from typing import Any

from config.redis_config import redis_client
from fastapi import Request
from fastapi.responses import JSONResponse
from logger import logger
from middleware.rate_limiter import (
    REVOCATION_FAIL_MODE,
    circuit_breaker,
    get_client_ip_from_scope,
)

from shared.jwt_utils import decode_access_token
from shared.log_utils import sanitize_for_log
from shared.security_config import get_jwt_secret

# Fail fast on startup if JWT_SECRET is missing, weak, or a known placeholder
JWT_SECRET = get_jwt_secret()


def _unauthorized_tuple(
    scope: MutableMapping[str, Any], *, invalid_token: bool
) -> tuple[int, dict, dict[str, str]]:
    req_id = scope.get("state", {}).get("request_id")
    if invalid_token:
        header_val = 'Bearer error="invalid_token"'
        detail = "Invalid or expired token"
    else:
        header_val = "Bearer"
        detail = "Authentication required"

    body = {"detail": detail, "message": detail}
    if req_id:
        body["request_id"] = req_id

    return 401, body, {"WWW-Authenticate": header_val}


def _deps_from_scope(scope: MutableMapping[str, Any] | None) -> Any:
    if not scope:
        return None
    app_obj = scope.get("app")
    if app_obj is None:
        return None
    state = getattr(app_obj, "state", None)
    return getattr(state, "gateway_deps", None) if state is not None else None


async def _check_token_revocation_scope(
    scope: MutableMapping[str, Any], jti: str, user_id: str, iat: float
) -> tuple[int, dict, dict[str, str]] | None:
    deps = _deps_from_scope(scope)
    active_redis = deps.redis_client if deps is not None else redis_client
    active_breaker = deps.circuit_breaker if deps is not None else circuit_breaker
    revocation_fail_mode = (
        deps.settings.revocation_fail_mode if deps is not None else REVOCATION_FAIL_MODE
    )
    prefix = deps.settings.redis_key_prefix if deps is not None else ""

    req_id = scope.get("state", {}).get("request_id")
    client_ip = get_client_ip_from_scope(scope)
    can_call, _is_probe = active_breaker.allow_request()
    if not can_call:
        if revocation_fail_mode == "closed":
            retry_after = active_breaker.retry_after_seconds()
            body = {"detail": "Authentication verification unavailable", "retry_after": retry_after}
            if req_id:
                body["request_id"] = req_id
            return 503, body, {"Retry-After": str(retry_after)}
        if active_breaker.should_log_throttled():
            logger.warning(
                f"Revocation check skipped (circuit {active_breaker.state}); failing OPEN | IP: {client_ip}"
            )
        return None

    try:
        deny_val, valid_after_val = await active_redis.mget(
            f"{prefix}jwt:deny:{jti}", f"{prefix}user:tokens_valid_after:{user_id}"
        )
        active_breaker.record_success()
    except Exception as error:
        active_breaker.record_failure(error)
        if revocation_fail_mode == "closed":
            retry_after = active_breaker.retry_after_seconds()
            if active_breaker.should_log_throttled():
                logger.error(
                    f"Revocation check Redis error; failing CLOSED (503) | IP: {client_ip} | {sanitize_for_log(error)}"
                )
            body = {"detail": "Authentication verification unavailable", "retry_after": retry_after}
            if req_id:
                body["request_id"] = req_id
            return 503, body, {"Retry-After": str(retry_after)}
        if active_breaker.should_log_throttled():
            logger.warning(
                f"Revocation check Redis error; failing OPEN | IP: {client_ip} | {sanitize_for_log(error)}"
            )
        return None

    if deny_val is not None:
        logger.warning(
            f"Rejected denylisted JWT | IP: {client_ip} | User: {sanitize_for_log(user_id)}"
        )
        return _unauthorized_tuple(scope, invalid_token=True)

    if valid_after_val is not None:
        try:
            if float(iat) < float(valid_after_val):
                logger.warning(
                    f"Rejected pre-cutoff JWT | IP: {client_ip} | User: {sanitize_for_log(user_id)}"
                )
                return _unauthorized_tuple(scope, invalid_token=True)
        except ValueError:
            pass

    return None


async def authenticate_scope(
    scope: MutableMapping[str, Any],
) -> tuple[int, dict, dict[str, str]] | None:
    """Pure ASGI scope authentication: validates Bearer JWT + Redis revocation."""
    deps = _deps_from_scope(scope)
    active_secret = deps.settings.jwt_secret if deps is not None else JWT_SECRET
    client_ip = get_client_ip_from_scope(scope)
    auth_header = None
    for k, v in scope.get("headers") or ():
        if k.lower() == b"authorization":
            auth_header = v.decode("latin-1", errors="ignore")
            break

    if not auth_header:
        logger.warning(
            f"Unauthorized Access Attempt | IP: {client_ip} | Path: {sanitize_for_log(scope.get('path', ''))}"
        )
        return _unauthorized_tuple(scope, invalid_token=False)

    try:
        parts = auth_header.split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise ValueError("Invalid authorization header format")

        token = parts[1]
        decoded = decode_access_token(token, secret=active_secret)
    except Exception as error:
        logger.warning(f"JWT Validation Failed | IP: {client_ip} | Error: {type(error).__name__}")
        return _unauthorized_tuple(scope, invalid_token=True)

    revoked = await _check_token_revocation_scope(
        scope,
        jti=str(decoded["jti"]),
        user_id=str(decoded["sub"]),
        iat=float(decoded["iat"]),
    )
    if revoked is not None:
        return revoked

    scope.setdefault("state", {})["user"] = decoded
    return None


def authorize_scope(
    scope: MutableMapping[str, Any], allowed_roles: list[str] | None
) -> tuple[int, dict, dict[str, str]] | None:
    if allowed_roles is None:
        return None

    client_ip = get_client_ip_from_scope(scope)
    state = scope.get("state", {})
    req_id = state.get("request_id")
    user = state.get("user")
    user_role = user.get("role") if user else None
    if user_role not in allowed_roles:
        logger.warning(
            f"Forbidden Access Attempt | IP: {client_ip} | {sanitize_for_log(scope.get('method', ''))} "
            f"{sanitize_for_log(scope.get('path', ''))} | Role: {sanitize_for_log(user_role)} | Required: {allowed_roles}"
        )
        body = {
            "detail": "Forbidden: insufficient permissions",
            "message": "Forbidden: insufficient permissions",
        }
        if req_id:
            body["request_id"] = req_id
        return 403, body, {}
    return None


async def auth_middleware(request: Request):
    err = await authenticate_scope(request.scope)
    if err is not None:
        st, body, hdrs = err
        return JSONResponse(status_code=st, content=body, headers=hdrs)
    return None


async def authorize_roles(request: Request, allowed_roles: list[str] | None):
    err = authorize_scope(request.scope, allowed_roles)
    if err is not None:
        st, body, hdrs = err
        return JSONResponse(status_code=st, content=body, headers=hdrs)
    return None
