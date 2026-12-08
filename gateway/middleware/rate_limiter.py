import ipaddress
import os
from collections.abc import MutableMapping
from typing import Any

from config.circuit_breaker import CircuitBreaker
from config.redis_config import redis_client
from fastapi import Request
from fastapi.responses import JSONResponse
from logger import logger

from shared.log_utils import sanitize_for_log


def _parse_int_env(name: str, default: int, min_value: int = 1) -> int:
    raw = os.getenv(name, str(default)).strip()
    value = int(raw)
    if value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    return value


def _parse_float_env(name: str, default: float, min_value: float = 0.0) -> float:
    raw = os.getenv(name, str(default)).strip()
    value = float(raw)
    if value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    return value


def _parse_fail_mode(name: str, default: str) -> str:
    mode = os.getenv(name, default).strip().lower()
    if mode not in ("open", "closed"):
        raise ValueError(f"{name} must be 'open' or 'closed', got {mode!r}")
    return mode


def _parse_trusted_proxies(raw: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        networks.append(ipaddress.ip_network(item, strict=False))
    return networks


RATE_LIMIT_WINDOW_SEC = _parse_int_env("RATE_LIMIT_WINDOW_SEC", 60)
IP_RATE_LIMIT_CAPACITY = _parse_int_env("IP_RATE_LIMIT_CAPACITY", 50)

AUTH_RATE_LIMIT_CAPACITY = _parse_int_env("AUTH_RATE_LIMIT_CAPACITY", 10)
AUTH_RATE_LIMIT_WINDOW_SEC = _parse_int_env("AUTH_RATE_LIMIT_WINDOW_SEC", 60)

RATE_LIMIT_TTL_MARGIN_MS = _parse_int_env("RATE_LIMIT_TTL_MARGIN_MS", 5000, min_value=0)

TIER_LIMITS = {
    "free": {
        "capacity": _parse_int_env("FREE_RATE_LIMIT_CAPACITY", 5),
        "window_sec": RATE_LIMIT_WINDOW_SEC,
    },
    "premium": {
        "capacity": _parse_int_env("PREMIUM_RATE_LIMIT_CAPACITY", 20),
        "window_sec": RATE_LIMIT_WINDOW_SEC,
    },
    "admin": {
        "capacity": _parse_int_env("ADMIN_RATE_LIMIT_CAPACITY", 60),
        "window_sec": RATE_LIMIT_WINDOW_SEC,
    },
}

RATE_LIMIT_FAIL_MODE = _parse_fail_mode("RATE_LIMIT_FAIL_MODE", "open")
RATE_LIMIT_FAIL_MODE_GENERAL = _parse_fail_mode(
    "RATE_LIMIT_FAIL_MODE_GENERAL", RATE_LIMIT_FAIL_MODE
)
RATE_LIMIT_FAIL_MODE_AUTH = _parse_fail_mode("RATE_LIMIT_FAIL_MODE_AUTH", "closed")
REVOCATION_FAIL_MODE = _parse_fail_mode("REVOCATION_FAIL_MODE", "closed")

REDIS_CB_FAILURE_THRESHOLD = _parse_int_env("REDIS_CB_FAILURE_THRESHOLD", 3)
REDIS_CB_FAILURE_WINDOW_SEC = _parse_float_env("REDIS_CB_FAILURE_WINDOW_SEC", 30.0, min_value=1.0)
REDIS_CB_COOLDOWN_SEC = _parse_float_env("REDIS_CB_COOLDOWN_SEC", 15.0, min_value=0.1)
RATE_LIMIT_LOG_INTERVAL_SEC = _parse_float_env("RATE_LIMIT_LOG_INTERVAL_SEC", 5.0, min_value=0.0)

TRUSTED_PROXY_NETWORKS = _parse_trusted_proxies(os.getenv("TRUSTED_PROXIES", ""))
TRUSTED_PROXY_HOPS = _parse_int_env("TRUSTED_PROXY_HOPS", 0, min_value=0)


class RedisCircuitBreaker(CircuitBreaker):
    """Redis rate-limiter / revocation circuit breaker with fail-mode metadata."""

    def __init__(
        self,
        failure_threshold: int = REDIS_CB_FAILURE_THRESHOLD,
        failure_window_sec: float = REDIS_CB_FAILURE_WINDOW_SEC,
        cooldown_sec: float = REDIS_CB_COOLDOWN_SEC,
        log_interval_sec: float = RATE_LIMIT_LOG_INTERVAL_SEC,
    ):
        super().__init__(
            name="redis",
            failure_threshold=failure_threshold,
            failure_window_sec=failure_window_sec,
            cooldown_sec=cooldown_sec,
            log_interval_sec=log_interval_sec,
        )

    def status(self) -> dict:
        return {
            **self.summary(),
            "fail_mode_general": RATE_LIMIT_FAIL_MODE_GENERAL,
            "fail_mode_auth": RATE_LIMIT_FAIL_MODE_AUTH,
            "revocation_fail_mode": REVOCATION_FAIL_MODE,
        }


circuit_breaker = RedisCircuitBreaker()


def _deps_from_scope(scope: MutableMapping[str, Any] | None) -> Any:
    if not scope:
        return None
    app_obj = scope.get("app")
    if app_obj is None:
        return None
    state = getattr(app_obj, "state", None)
    return getattr(state, "gateway_deps", None) if state is not None else None


def _is_trusted_proxy_ip(ip_str: str, networks: Any = None) -> bool:
    nets = TRUSTED_PROXY_NETWORKS if networks is None else networks
    if not nets:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in nets)


def is_trusted_proxy_peer_scope(scope: MutableMapping[str, Any]) -> bool:
    deps = _deps_from_scope(scope)
    nets = deps.settings.trusted_proxy_networks if deps is not None else None
    client = scope.get("client")
    raw_peer = client[0] if (client and len(client) >= 1 and client[0]) else ""
    return _is_trusted_proxy_ip(raw_peer, nets)


def is_trusted_proxy_peer(request: Request) -> bool:
    return is_trusted_proxy_peer_scope(request.scope)


def get_client_ip_from_scope(scope: MutableMapping[str, Any]) -> str:
    """
    Pure ASGI client IP resolver. Only honors X-Forwarded-For when direct socket peer
    is in TRUSTED_PROXIES. Walks X-Forwarded-For right-to-left and validates IP syntax.
    """
    deps = _deps_from_scope(scope)
    nets = deps.settings.trusted_proxy_networks if deps is not None else None
    hops = deps.settings.trusted_proxy_hops if deps is not None else TRUSTED_PROXY_HOPS

    client = scope.get("client")
    raw_peer = client[0] if (client and len(client) >= 1 and client[0]) else "127.0.0.1"
    try:
        ipaddress.ip_address(raw_peer)
        peer_ip = raw_peer
    except ValueError:
        peer_ip = "127.0.0.1"

    if not _is_trusted_proxy_ip(peer_ip, nets):
        return peer_ip

    xff_parts: list[str] = []
    for k, v in scope.get("headers") or ():
        if k.lower() == b"x-forwarded-for":
            xff_parts.append(v.decode("latin-1", errors="ignore"))
    xff = ", ".join(xff_parts)
    if not xff:
        return peer_ip

    parts = [p.strip() for p in xff.split(",") if p.strip()]
    if not parts:
        return peer_ip

    if hops > 1:
        if len(parts) <= (hops - 1):
            return peer_ip
        parts = parts[: len(parts) - (hops - 1)]

    for candidate in reversed(parts):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return peer_ip
        if not _is_trusted_proxy_ip(candidate, nets):
            return candidate

    return peer_ip


def get_client_ip(request: Request) -> str:
    return get_client_ip_from_scope(request.scope)


def pick_most_restrictive_headers(h1: dict[str, str], h2: dict[str, str]) -> dict[str, str]:
    if not h1:
        return h2
    if not h2:
        return h1
    rem1 = int(h1.get("X-RateLimit-Remaining", "0"))
    rem2 = int(h2.get("X-RateLimit-Remaining", "0"))
    if rem1 != rem2:
        return h1 if rem1 < rem2 else h2
    lim1 = int(h1.get("X-RateLimit-Limit", "0"))
    lim2 = int(h2.get("X-RateLimit-Limit", "0"))
    return h1 if lim1 <= lim2 else h2


# Redis Lua script for atomic token bucket read-modify-write (constant name triggers S105)
LUA_TOKEN_BUCKET = """
local key = KEYS[1]
local new_capacity = tonumber(ARGV[1])
local new_refill_rate = tonumber(ARGV[2])
local ttl_margin_ms = tonumber(ARGV[3]) or 5000

local time_parts = redis.call('TIME')
local now_ms = (tonumber(time_parts[1]) * 1000) + math.floor(tonumber(time_parts[2]) / 1000)

local data = redis.call('HMGET', key, 'tokens', 'last_updated', 'capacity', 'refill_rate')
local tokens = tonumber(data[1])
local last_updated = tonumber(data[2])
local stored_capacity = tonumber(data[3])
local stored_refill_rate = tonumber(data[4])

if not tokens or not last_updated then
    tokens = new_capacity
    last_updated = now_ms
else
    local elapsed_ms = math.max(0, now_ms - last_updated)
    local active_capacity = stored_capacity or new_capacity
    local active_refill_rate = stored_refill_rate or new_refill_rate

    if elapsed_ms > 0 then
        tokens = math.min(active_capacity, tokens + (elapsed_ms * active_refill_rate))
    end
    last_updated = now_ms

    if stored_capacity and stored_capacity ~= new_capacity then
        tokens = math.min(new_capacity, math.max(0, tokens + (new_capacity - stored_capacity)))
    end
end

local full_refill_ms = math.ceil(new_capacity / new_refill_rate)
local ttl_ms = full_refill_ms + ttl_margin_ms

if tokens >= 1 then
    tokens = tokens - 1
    redis.call('HSET', key,
        'tokens', tokens,
        'last_updated', last_updated,
        'capacity', new_capacity,
        'refill_rate', new_refill_rate
    )
    redis.call('PEXPIRE', key, ttl_ms)
    local reset_sec = math.ceil((new_capacity - tokens) / (new_refill_rate * 1000))
    return {1, math.floor(tokens), 0, reset_sec}
else
    redis.call('HSET', key,
        'tokens', tokens,
        'last_updated', last_updated,
        'capacity', new_capacity,
        'refill_rate', new_refill_rate
    )
    redis.call('PEXPIRE', key, ttl_ms)
    local retry_after = math.max(1, math.ceil((1 - tokens) / (new_refill_rate * 1000)))
    local reset_sec = math.ceil((new_capacity - tokens) / (new_refill_rate * 1000))
    return {0, 0, retry_after, reset_sec}
end
"""  # noqa: S105  # Redis Lua token-bucket script, not a password

rate_limit_script = redis_client.register_script(LUA_TOKEN_BUCKET)


def _fail_policy_tuple(
    fail_mode: str,
    context: str,
    reason: str,
    request_id: str | None = None,
    breaker: Any = None,
) -> tuple[tuple[int, dict, dict[str, str]] | None, dict[str, str]]:
    active_breaker = circuit_breaker if breaker is None else breaker
    if fail_mode == "closed":
        retry_after = active_breaker.retry_after_seconds()
        if active_breaker.should_log_throttled():
            logger.error(
                f"Redis unavailable ({sanitize_for_log(context)}); failing CLOSED (503): {sanitize_for_log(reason)}"
            )
        body = {"detail": "Rate limiter unavailable", "retry_after": retry_after}
        if request_id:
            body["request_id"] = request_id
        return (503, body, {"Retry-After": str(retry_after)}), {}

    if active_breaker.should_log_throttled():
        logger.warning(
            f"Redis unavailable ({sanitize_for_log(context)}); failing OPEN: {sanitize_for_log(reason)}"
        )
    return None, {}


async def check_rate_limit_raw(
    key: str,
    capacity: int,
    window_sec: int,
    fail_mode: str,
    context: str,
    request_id: str | None = None,
    *,
    script: Any = None,
    breaker: Any = None,
    ttl_margin_ms: int | None = None,
) -> tuple[tuple[int, dict, dict[str, str]] | None, dict[str, str]]:
    active_breaker = circuit_breaker if breaker is None else breaker
    active_script = rate_limit_script if script is None else script
    active_margin_ms = RATE_LIMIT_TTL_MARGIN_MS if ttl_margin_ms is None else ttl_margin_ms

    can_call, _is_probe = active_breaker.allow_request()
    if not can_call:
        return _fail_policy_tuple(
            fail_mode,
            context,
            f"circuit breaker {active_breaker.state}",
            request_id=request_id,
            breaker=active_breaker,
        )

    refill_rate_per_ms = capacity / (window_sec * 1000.0)

    try:
        result = await active_script(
            keys=[key],
            args=[capacity, refill_rate_per_ms, active_margin_ms],
        )
        active_breaker.record_success()

        allowed = int(result[0])
        remaining = int(result[1])
        retry_after = int(result[2])
        reset_after = int(result[3])

        headers = {
            "X-RateLimit-Limit": str(capacity),
            "X-RateLimit-Remaining": str(remaining),
            "X-RateLimit-Reset": str(reset_after),
        }

        if allowed == 0:
            headers["Retry-After"] = str(retry_after)
            logger.warning(f"Rate Limit Exceeded ({sanitize_for_log(context)}) | Limit: {capacity}")
            body = {
                "detail": "Too many requests",
                "message": "Too many requests",
                "limit": capacity,
                "retry_after": retry_after,
            }
            if request_id:
                body["request_id"] = request_id
            return (429, body, headers), headers

        return None, headers

    except Exception as error:
        active_breaker.record_failure(error)
        return _fail_policy_tuple(
            fail_mode, context, str(error), request_id=request_id, breaker=active_breaker
        )


async def check_rate_limit(
    key: str,
    capacity: int,
    window_sec: int,
    fail_mode: str,
    context: str,
    request_id: str | None = None,
) -> tuple[JSONResponse | None, dict[str, str]]:
    err, headers = await check_rate_limit_raw(
        key, capacity, window_sec, fail_mode, context, request_id=request_id
    )
    if err is not None:
        st, body, err_hdrs = err
        return JSONResponse(status_code=st, content=body, headers=err_hdrs), headers
    return None, headers


async def ip_rate_limit_scope(
    scope: MutableMapping[str, Any], profile: str = "general"
) -> tuple[tuple[int, dict, dict[str, str]] | None, dict[str, str]]:
    deps = _deps_from_scope(scope)
    ip = get_client_ip_from_scope(scope)
    req_id = scope.get("state", {}).get("request_id")
    prefix = deps.settings.redis_key_prefix if deps is not None else ""
    script = deps.rate_limit_script if deps is not None else None
    breaker = deps.circuit_breaker if deps is not None else None
    ttl_margin_ms = deps.settings.rate_limit_ttl_margin_ms if deps is not None else None

    if profile in ("auth", "auth_login"):
        return await check_rate_limit_raw(
            key=f"{prefix}auth_limit:ip:{ip}",
            capacity=(
                deps.settings.auth_rate_limit_capacity
                if deps is not None
                else AUTH_RATE_LIMIT_CAPACITY
            ),
            window_sec=(
                deps.settings.auth_rate_limit_window_sec
                if deps is not None
                else AUTH_RATE_LIMIT_WINDOW_SEC
            ),
            fail_mode=(
                deps.settings.rate_limit_fail_mode_auth
                if deps is not None
                else RATE_LIMIT_FAIL_MODE_AUTH
            ),
            context=f"auth_ip:{ip}",
            request_id=req_id,
            script=script,
            breaker=breaker,
            ttl_margin_ms=ttl_margin_ms,
        )

    return await check_rate_limit_raw(
        key=f"{prefix}rate_limit:ip:{ip}",
        capacity=(
            deps.settings.ip_rate_limit_capacity if deps is not None else IP_RATE_LIMIT_CAPACITY
        ),
        window_sec=(
            deps.settings.rate_limit_window_sec if deps is not None else RATE_LIMIT_WINDOW_SEC
        ),
        fail_mode=(
            deps.settings.rate_limit_fail_mode_general
            if deps is not None
            else RATE_LIMIT_FAIL_MODE_GENERAL
        ),
        context=f"ip:{ip}",
        request_id=req_id,
        script=script,
        breaker=breaker,
        ttl_margin_ms=ttl_margin_ms,
    )


async def user_rate_limit_scope(
    scope: MutableMapping[str, Any],
) -> tuple[tuple[int, dict, dict[str, str]] | None, dict[str, str]]:
    user = scope.get("state", {}).get("user")
    if not user or not user.get("sub"):
        return None, {}

    deps = _deps_from_scope(scope)
    tier_limits = deps.settings.tier_limits if deps is not None else TIER_LIMITS
    prefix = deps.settings.redis_key_prefix if deps is not None else ""
    script = deps.rate_limit_script if deps is not None else None
    breaker = deps.circuit_breaker if deps is not None else None
    ttl_margin_ms = deps.settings.rate_limit_ttl_margin_ms if deps is not None else None
    fail_mode = (
        deps.settings.rate_limit_fail_mode_general
        if deps is not None
        else RATE_LIMIT_FAIL_MODE_GENERAL
    )

    user_id = str(user["sub"])
    user_tier = str(user.get("role", "free"))
    config = tier_limits.get(user_tier, tier_limits["free"])
    req_id = scope.get("state", {}).get("request_id")

    return await check_rate_limit_raw(
        key=f"{prefix}rate_limit:user:{user_id}",
        capacity=config["capacity"],
        window_sec=config["window_sec"],
        fail_mode=fail_mode,
        context=f"user:{user_id}|tier:{user_tier}",
        request_id=req_id,
        script=script,
        breaker=breaker,
        ttl_margin_ms=ttl_margin_ms,
    )


async def ip_rate_limiter(
    request: Request, profile: str = "general"
) -> tuple[JSONResponse | None, dict[str, str]]:
    err, headers = await ip_rate_limit_scope(request.scope, profile=profile)
    if err is not None:
        st, body, err_hdrs = err
        return JSONResponse(status_code=st, content=body, headers=err_hdrs), headers
    return None, headers


async def user_rate_limiter(
    request: Request,
) -> tuple[JSONResponse | None, dict[str, str]]:
    err, headers = await user_rate_limit_scope(request.scope)
    if err is not None:
        st, body, err_hdrs = err
        return JSONResponse(status_code=st, content=body, headers=err_hdrs), headers
    return None, headers
