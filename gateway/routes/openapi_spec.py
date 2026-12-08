"""Deterministic OpenAPI 3.x generator driven directly by ROUTES_CONFIG and gateway policies."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from routes.routes_config import classify_operation_access, resolve_route

_BODY_METHODS = {"POST", "PUT", "PATCH"}

_AUTH_ENDPOINT_DESCRIPTIONS: dict[tuple[str, str], tuple[str, str]] = {
    ("/auth/register", "POST"): (
        "Register a new user account",
        "Public endpoint subject to the strict `auth` IP rate limiter. Server assigns `free` role.",
    ),
    ("/auth/login", "POST"): (
        "Authenticate and obtain access + refresh tokens",
        "Public endpoint subject to `auth_login` IP rate limiting and progressive `(IP + username)` lockout.",
    ),
    ("/auth/refresh", "POST"): (
        "Rotate refresh token and issue new token pair",
        "Authenticated by `refresh_token` in the JSON request body (no `Authorization: Bearer` header needed).",
    ),
    ("/auth/logout", "POST"): (
        "Revoke current access JWT (and optional refresh token family)",
        "Access-token-authenticated via `Authorization: Bearer <jwt>`. Enforced by `auth-service` and denylisted in Redis.",
    ),
    ("/auth/logout-all", "POST"): (
        "Revoke all active sessions for current user",
        "Access-token-authenticated via `Authorization: Bearer <jwt>`. Advances `tokens_valid_after` cutoff in Redis and MongoDB.",
    ),
    ("/auth/users", "GET"): (
        "List registered users",
        "Protected `auth-service` admin endpoint.",
    ),
    ("/auth/users", "PATCH"): (
        "Update user role and revoke prior sessions",
        "Protected `auth-service` admin endpoint. Invalidates existing access and refresh tokens for the target user.",
    ),
}


def _reusable_headers() -> dict[str, Any]:
    return {
        "X-Request-ID": {
            "description": "Server-validated or generated correlation request ID.",
            "schema": {"type": "string"},
        },
        "WWW-Authenticate": {
            "description": "Bearer authentication challenge on HTTP 401.",
            "schema": {"type": "string", "example": 'Bearer error="invalid_token"'},
        },
        "Retry-After": {
            "description": "Seconds until the caller may retry cleanly.",
            "schema": {"type": "integer", "minimum": 1},
        },
        "X-RateLimit-Limit": {
            "description": "Active bucket capacity for the current window.",
            "schema": {"type": "integer"},
        },
        "X-RateLimit-Remaining": {
            "description": "Remaining integer tokens in the most restrictive active bucket.",
            "schema": {"type": "integer"},
        },
        "X-RateLimit-Reset": {
            "description": "Seconds until the bucket refills to full capacity.",
            "schema": {"type": "integer"},
        },
    }


def _error_schema_ref() -> dict[str, Any]:
    return {
        "application/json": {
            "schema": {
                "type": "object",
                "properties": {
                    "detail": {"type": "string"},
                    "request_id": {"type": "string"},
                },
                "required": ["detail"],
            }
        }
    }


def _reusable_responses() -> dict[str, Any]:
    rl_hdrs = {
        "X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"},
        "X-RateLimit-Limit": {"$ref": "#/components/headers/X-RateLimit-Limit"},
        "X-RateLimit-Remaining": {"$ref": "#/components/headers/X-RateLimit-Remaining"},
        "X-RateLimit-Reset": {"$ref": "#/components/headers/X-RateLimit-Reset"},
    }
    return {
        "UnauthorizedError": {
            "description": "Missing, malformed, expired, or revoked Bearer JWT.",
            "headers": {
                "WWW-Authenticate": {"$ref": "#/components/headers/WWW-Authenticate"},
                "X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"},
            },
            "content": _error_schema_ref(),
        },
        "ForbiddenError": {
            "description": "Authenticated caller lacks a required role for this route/method.",
            "headers": {"X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"}},
            "content": _error_schema_ref(),
        },
        "PayloadTooLargeError": {
            "description": "Request body exceeded MAX_REQUEST_BODY_BYTES (or per-route limit).",
            "headers": {"X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"}},
            "content": _error_schema_ref(),
        },
        "RateLimitedError": {
            "description": "Token-bucket quota exhausted (IP, auth, or user tier bucket).",
            "headers": {
                **rl_hdrs,
                "Retry-After": {"$ref": "#/components/headers/Retry-After"},
            },
            "content": _error_schema_ref(),
        },
        "ServiceUnavailableError": {
            "description": "Upstream unreachable, circuit open, bulkhead full, or closed-mode Redis outage.",
            "headers": {
                "X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"},
                "Retry-After": {"$ref": "#/components/headers/Retry-After"},
            },
            "content": _error_schema_ref(),
        },
        "GatewayTimeoutError": {
            "description": "Upstream connect, read/write, or total request deadline exceeded.",
            "headers": {"X-Request-ID": {"$ref": "#/components/headers/X-Request-ID"}},
            "content": _error_schema_ref(),
        },
    }


def _tag_for_path(path: str) -> str:
    if path in (
        "/",
        "/health",
        "/health/live",
        "/health/ready",
        "/docs",
        "/redoc",
        "/openapi.json",
    ):
        return "Health & Metadata"
    if path.startswith("/auth"):
        return "Authentication"
    if path.startswith("/api/users"):
        return "Users (Proxied)"
    if path.startswith("/api/products"):
        return "Products (Proxied)"
    if path.startswith("/api/orders"):
        return "Orders (Proxied)"
    return "Proxied Routes"


def _concrete_sample_path(template_path: str) -> str:
    return template_path.replace("{path}", "sample-id")


def build_openapi_schema(
    app_inst: FastAPI, routes_config: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Build deterministic OpenAPI schema whose per-operation security reflects ROUTES_CONFIG."""
    schema = get_openapi(
        title=app_inst.title,
        version=app_inst.version,
        description=app_inst.description,
        routes=app_inst.routes,
    )
    schema.pop("security", None)

    components = schema.setdefault("components", {})
    components["securitySchemes"] = {
        "bearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "HS256 access token issued by POST /auth/login or POST /auth/refresh.",
        }
    }
    components["headers"] = _reusable_headers()
    components["responses"] = _reusable_responses()

    for raw_path, path_item in schema.get("paths", {}).items():
        if not isinstance(path_item, dict):
            continue
        for method_lower, op in path_item.items():
            if not isinstance(op, dict):
                continue
            method = method_lower.upper()
            op["tags"] = [_tag_for_path(raw_path)]
            responses = op.setdefault("responses", {})
            responses["429"] = {"$ref": "#/components/responses/RateLimitedError"}

            # Built-in gateway health & status endpoints are always explicitly public
            if raw_path in ("/", "/health", "/health/live", "/health/ready"):
                op["security"] = []
                if raw_path == "/health/ready":
                    responses["503"] = {"$ref": "#/components/responses/ServiceUnavailableError"}
                if raw_path == "/":
                    op["summary"] = "Gateway status summary (alias for /health)"
                continue

            sample_path = _concrete_sample_path(raw_path)
            prefix, route_cfg, method_policy, _ = resolve_route(
                sample_path, method, routes_config=routes_config
            )
            if route_cfg is None or method_policy is None:
                op["security"] = []
                continue

            info = classify_operation_access(route_cfg, method_policy)
            auth_scheme = str(info["auth_scheme"])
            roles = list(info["roles"]) if isinstance(info["roles"], list) else []
            upstream = str(info["upstream"])
            profile = str(info["rate_limit_profile"])

            op["x-upstream"] = upstream
            op["x-rate-limit-profile"] = profile

            if auth_scheme == "bearer":
                op["security"] = [{"bearerAuth": []}]
                responses["401"] = {"$ref": "#/components/responses/UnauthorizedError"}
            else:
                op["security"] = []

            if roles:
                op["x-required-roles"] = roles
                if info["protected_at_gateway"]:
                    responses["403"] = {"$ref": "#/components/responses/ForbiddenError"}

            responses["503"] = {"$ref": "#/components/responses/ServiceUnavailableError"}
            responses["504"] = {"$ref": "#/components/responses/GatewayTimeoutError"}
            if method in _BODY_METHODS:
                responses["413"] = {"$ref": "#/components/responses/PayloadTooLargeError"}

            auth_meta = _AUTH_ENDPOINT_DESCRIPTIONS.get((prefix or raw_path, method))
            desc_parts: list[str] = []
            if auth_meta:
                op["summary"] = auth_meta[0]
                desc_parts.append(auth_meta[1])
            else:
                op["summary"] = f"{method} {raw_path} (proxied to {upstream})"
                desc_parts.append(
                    f"Proxied verbatim to `{upstream}` (payload schema owned by `{upstream}`; not merged here)."
                )

            if roles:
                desc_parts.append(f"Requires role(s): {', '.join(f'`{r}`' for r in roles)}.")
            desc_parts.append(f"Rate-limit profile: `{profile}`.")
            op["description"] = " ".join(desc_parts)

            if prefix == "/auth/refresh" and method == "POST":
                op["requestBody"] = {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["refresh_token"],
                                "properties": {
                                    "refresh_token": {
                                        "type": "string",
                                        "description": "Opaque refresh token issued by /auth/login or /auth/refresh.",
                                    }
                                },
                                "additionalProperties": False,
                            }
                        }
                    },
                }

    return schema
