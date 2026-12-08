import os
import re
from typing import Any
from urllib.parse import unquote

MAX_PATH_LENGTH = int(os.getenv("MAX_PATH_LENGTH", "2048"))
MAX_HEADER_COUNT = int(os.getenv("MAX_HEADER_COUNT", "100"))
MAX_HEADER_BYTES = int(os.getenv("MAX_HEADER_BYTES", "16384"))
MAX_REQUEST_BODY_BYTES = int(os.getenv("MAX_REQUEST_BODY_BYTES", str(1024 * 1024)))  # 1 MiB


def _default_upstream_cfg() -> dict:
    return {
        "timeouts": {
            "connect": float(os.getenv("UPSTREAM_CONNECT_TIMEOUT_SEC", "3.0")),
            "read": float(os.getenv("UPSTREAM_READ_TIMEOUT_SEC", "10.0")),
            "write": float(os.getenv("UPSTREAM_WRITE_TIMEOUT_SEC", "10.0")),
            "pool": float(os.getenv("UPSTREAM_POOL_TIMEOUT_SEC", "2.0")),
            "total_deadline": float(os.getenv("UPSTREAM_TOTAL_DEADLINE_SEC", "15.0")),
        },
        "max_body_bytes": MAX_REQUEST_BODY_BYTES,
        "retries": {
            "max_attempts": int(os.getenv("UPSTREAM_RETRY_MAX_ATTEMPTS", "2")),
            "backoff_base_sec": float(os.getenv("UPSTREAM_RETRY_BACKOFF_BASE_SEC", "0.1")),
            "backoff_max_sec": float(os.getenv("UPSTREAM_RETRY_BACKOFF_MAX_SEC", "1.0")),
            "retry_budget_ratio": float(os.getenv("UPSTREAM_RETRY_BUDGET_RATIO", "0.2")),
            "retry_budget_burst": float(os.getenv("UPSTREAM_RETRY_BUDGET_BURST", "3.0")),
            "idempotent_methods": {"GET", "HEAD", "OPTIONS"},
        },
        "max_concurrency": int(os.getenv("UPSTREAM_MAX_CONCURRENCY", "50")),
        "queue_timeout_sec": float(os.getenv("UPSTREAM_QUEUE_TIMEOUT_SEC", "0.5")),
        "breaker": {
            "failure_threshold": int(os.getenv("UPSTREAM_CB_FAILURE_THRESHOLD", "5")),
            "failure_window_sec": float(os.getenv("UPSTREAM_CB_FAILURE_WINDOW_SEC", "30.0")),
            "cooldown_sec": float(os.getenv("UPSTREAM_CB_COOLDOWN_SEC", "15.0")),
        },
    }


UPSTREAM_CONFIGS: dict[str, dict[str, Any]] = {
    "user-service": _default_upstream_cfg(),
    "product-service": _default_upstream_cfg(),
    "order-service": _default_upstream_cfg(),
    "auth-service": _default_upstream_cfg(),
}

# Per-route, per-method security, rate-limiting, and upstream resilience policies.
# Default-deny: any route or HTTP method not explicitly listed here is denied.
ROUTES_CONFIG: dict[str, dict[str, Any]] = {
    "/api/users": {
        "upstream": "user-service",
        "target": "http://user-service:5051",
        "rate_limit_profile": "general",
        "methods": {
            "GET": {"protected": False},
            "POST": {"protected": True, "roles": ["admin"]},
            "PUT": {"protected": True, "roles": ["admin"]},
            "DELETE": {"protected": True, "roles": ["admin"]},
        },
    },
    "/api/products": {
        "upstream": "product-service",
        "target": "http://product-service:5052",
        "rate_limit_profile": "general",
        "methods": {
            "GET": {"protected": False},
            "POST": {"protected": True, "roles": ["admin"]},
            "PUT": {"protected": True, "roles": ["admin"]},
            "DELETE": {"protected": True, "roles": ["admin"]},
        },
    },
    "/api/orders": {
        "upstream": "order-service",
        "target": "http://order-service:5053",
        "rate_limit_profile": "general",
        "methods": {
            "GET": {"protected": True, "roles": ["free", "premium", "admin"]},
            "POST": {"protected": True, "roles": ["free", "premium", "admin"]},
            "PUT": {"protected": True, "roles": ["free", "premium", "admin"]},
            "DELETE": {"protected": True, "roles": ["free", "premium", "admin"]},
        },
    },
    "/auth/register": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "auth",
        "exact": True,
        "methods": {
            "POST": {"protected": False},
        },
    },
    "/auth/login": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "auth_login",
        "exact": True,
        "methods": {
            "POST": {"protected": False},
        },
    },
    "/auth/refresh": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "auth",
        "exact": True,
        "methods": {
            "POST": {"protected": False, "auth_scheme": "refresh_token"},
        },
    },
    "/auth/logout": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "auth",
        "exact": True,
        "methods": {
            "POST": {"protected": False, "auth_scheme": "bearer"},
        },
    },
    "/auth/logout-all": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "auth",
        "exact": True,
        "methods": {
            "POST": {"protected": False, "auth_scheme": "bearer"},
        },
    },
    "/auth/users": {
        "upstream": "auth-service",
        "target": "http://auth-service:5054",
        "strip_prefix": "/auth",
        "rate_limit_profile": "general",
        "methods": {
            "GET": {"protected": True, "roles": ["admin"]},
            "PATCH": {"protected": True, "roles": ["admin"]},
        },
    },
}

_SORTED_PREFIXES = sorted(ROUTES_CONFIG.keys(), key=len, reverse=True)
_HEX_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_ENCODED_SLASH_OR_BACKSLASH_RE = re.compile(r"%(2f|5c|3b)", re.IGNORECASE)
_DOUBLE_ENCODED_DOT_RE = re.compile(r"%252e", re.IGNORECASE)


def _has_control_bytes(raw: bytes) -> bool:
    return any(b < 0x20 or b == 0x7F for b in raw)


def _has_invalid_percent_encoding(raw_str: str) -> bool:
    idx = 0
    while True:
        pos = raw_str.find("%", idx)
        if pos == -1:
            return False
        if pos + 2 >= len(raw_str) or not _HEX_RE.match(raw_str[pos + 1 : pos + 3]):
            return True
        idx = pos + 3


def validate_headers_and_host(raw_headers: list[tuple[bytes, bytes]]) -> tuple[bool, int, str]:
    """Validate header count, total byte size, and Host integrity."""
    if len(raw_headers) > MAX_HEADER_COUNT:
        return False, 431, "Too many headers"

    total_bytes = 0
    host_values: list[bytes] = []
    for k, v in raw_headers:
        total_bytes += len(k) + len(v)
        if total_bytes > MAX_HEADER_BYTES:
            return False, 431, "Header fields too large"
        if _has_control_bytes(k) or _has_control_bytes(v):
            return False, 400, "Invalid control character in header"
        if k.lower() == b"host":
            host_values.append(v)

    if len(host_values) > 1:
        return False, 400, "Multiple Host headers"
    if len(host_values) == 1:
        host_str = host_values[0].decode("latin-1", errors="ignore").strip()
        if not host_str or "@" in host_str or "/" in host_str or any(c.isspace() for c in host_str):
            return False, 400, "Invalid Host header"

    return True, 200, ""


def validate_raw_path(raw_bytes: bytes | None, fallback_path: str = "/") -> tuple[bool, str, str]:
    """
    Validate raw undecoded request path strictly before policy lookup or forwarding.
    Rejects rather than rewriting so there is never a parser differential.
    Returns (is_valid, canonical_raw_path_str, rejection_reason).
    """
    if raw_bytes is None or len(raw_bytes) == 0:
        raw_bytes = fallback_path.encode("latin-1")

    if _has_control_bytes(raw_bytes):
        return False, "", "Control character in path"

    try:
        raw_str = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return False, "", "Non-ASCII raw path bytes"

    if len(raw_str) > MAX_PATH_LENGTH:
        return False, "", "Path exceeds maximum length"

    # Reject absolute-form targets (e.g., GET http://evil/...)
    if not raw_str.startswith("/"):
        return False, "", "Absolute-form target rejected"

    if "\\" in raw_str or ";" in raw_str or "//" in raw_str:
        return False, "", "Disallowed path separator or parameter"

    if _has_invalid_percent_encoding(raw_str):
        return False, "", "Invalid percent-encoding"

    if _ENCODED_SLASH_OR_BACKSLASH_RE.search(raw_str) or _DOUBLE_ENCODED_DOT_RE.search(raw_str):
        return False, "", "Encoded separator or double-encoded dot rejected"

    once = unquote(raw_str)
    twice = unquote(once)
    if _has_control_bytes(once.encode("utf-8", errors="ignore")) or "\\" in once or ";" in once:
        return False, "", "Encoded control character or separator"

    for candidate in (raw_str, once, twice):
        for seg in candidate.split("/"):
            if seg in (".", ".."):
                return False, "", "Dot-segment rejected"

    return True, raw_str, ""


def normalize_path(raw_path: str) -> str:
    """Strip single trailing slash (except '/') for route lookup."""
    if not raw_path or raw_path == "/":
        return "/"
    return raw_path[:-1] if raw_path.endswith("/") else raw_path


def has_path_traversal(raw_url_path: str, raw_bytes_path: bytes | None = None) -> bool:
    """Compatibility helper for unit tests: True when path validation rejects the target."""
    raw = raw_bytes_path if raw_bytes_path is not None else raw_url_path.encode("latin-1")
    ok, _, _ = validate_raw_path(raw, raw_url_path)
    return not ok


def resolve_route(raw_path: str, method: str, routes_config: dict | None = None):
    """
    Resolve canonical path and HTTP method against ROUTES_CONFIG (or injected routes_config).
    Returns (prefix, route_cfg, method_policy, canonical_raw_path).
    - Segment-boundary matching: '/api/products' matches '/api/products' or '/api/products/...', never '/api/productsX'.
    - Case-insensitive prefix/method matching.
    - Returns method_policy=None for unlisted methods (default-deny).
    """
    lookup_trimmed = normalize_path(raw_path)
    lookup_lower = lookup_trimmed.lower()
    upper_method = method.upper()

    active_routes = ROUTES_CONFIG if routes_config is None else routes_config
    prefixes = (
        _SORTED_PREFIXES
        if routes_config is None
        else sorted(active_routes.keys(), key=len, reverse=True)
    )

    for prefix in prefixes:
        cfg = active_routes[prefix]
        if cfg.get("exact"):
            matched = lookup_lower == prefix
        else:
            matched = lookup_lower == prefix or lookup_lower.startswith(prefix + "/")

        if matched:
            method_policy = cfg["methods"].get(upper_method)
            return prefix, cfg, method_policy, raw_path

    return None, None, None, raw_path


def get_upstream_config(route_cfg: dict, upstream_configs: dict | None = None) -> tuple[str, dict]:
    name = route_cfg["upstream"]
    active_upstreams = UPSTREAM_CONFIGS if upstream_configs is None else upstream_configs
    base = active_upstreams[name]
    merged = {
        "timeouts": {**base["timeouts"], **route_cfg.get("timeouts", {})},
        "max_body_bytes": route_cfg.get("max_body_bytes", base["max_body_bytes"]),
        "retries": {**base["retries"], **route_cfg.get("retries", {})},
        "max_concurrency": route_cfg.get("max_concurrency", base["max_concurrency"]),
        "queue_timeout_sec": route_cfg.get("queue_timeout_sec", base["queue_timeout_sec"]),
        "breaker": {**base["breaker"], **route_cfg.get("breaker", {})},
    }
    return name, merged


def classify_operation_access(route_cfg: dict, method_policy: dict) -> dict[str, object]:
    """
    Single source of truth classifying endpoint access for docs and OpenAPI generation.
    Preserves runtime gateway enforcement (which strictly checks method_policy['protected'] and 'roles').
    """
    protected = bool(method_policy.get("protected", True))
    default_scheme = "bearer" if protected else "none"
    auth_scheme = str(method_policy.get("auth_scheme", default_scheme))
    roles = list(method_policy.get("roles") or [])

    if auth_scheme == "none" and not protected:
        access = "Public"
    elif auth_scheme == "refresh_token":
        access = "Refresh-token-authenticated"
    elif auth_scheme == "bearer" and not protected:
        access = "Access-token-authenticated (upstream JWT)"
    elif roles == ["admin"]:
        access = "Admin-only"
    else:
        access = "Access-token-authenticated"

    return {
        "protected_at_gateway": protected,
        "auth_scheme": auth_scheme,
        "access": access,
        "roles": roles,
        "rate_limit_profile": str(route_cfg.get("rate_limit_profile", "general")),
        "upstream": str(route_cfg["upstream"]),
    }
