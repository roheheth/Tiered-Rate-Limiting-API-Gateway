import json
import os
import time
import uuid

from logger import logger
from middleware.auth import authenticate_scope, authorize_scope
from middleware.rate_limiter import (
    get_client_ip_from_scope,
    ip_rate_limit_scope,
    is_trusted_proxy_peer_scope,
    pick_most_restrictive_headers,
    user_rate_limit_scope,
)
from proxy.forwarder import proxy_asgi_request
from proxy.headers import has_method_override_header
from proxy.tracing import format_traceparent, parse_or_start_trace
from routes.routes_config import (
    get_upstream_config,
    resolve_route,
    validate_headers_and_host,
    validate_raw_path,
)

from shared.log_utils import is_valid_request_id, sanitize_for_log

DOCS_ENABLED = os.getenv("DOCS_ENABLED", "false").strip().lower() == "true"
HSTS_ENABLED = os.getenv("HSTS_ENABLED", "false").strip().lower() == "true"
HSTS_MAX_AGE = int(os.getenv("HSTS_MAX_AGE", "31536000"))

_BUILTIN_PUBLIC_PATHS = {"/", "/health", "/health/live", "/health/ready"}
_BUILTIN_DOCS_PATHS = {"/docs", "/redoc", "/openapi.json"}


def _raw_header_get(raw_headers: list[tuple[bytes, bytes]], name: bytes) -> str | None:
    low = name.lower()
    for k, v in raw_headers:
        if k.lower() == low:
            return v.decode("latin-1", errors="ignore")
    return None


def _raw_header_has(raw_headers: list[tuple[bytes, bytes]], name: bytes) -> bool:
    low = name.lower()
    return any(k.lower() == low for k, _ in raw_headers)


def _raw_header_set(
    raw_headers: list[tuple[bytes, bytes]], name: bytes, value: bytes
) -> list[tuple[bytes, bytes]]:
    low = name.lower()
    filtered = [(k, v) for k, v in raw_headers if k.lower() != low]
    filtered.append((low, value))
    return filtered


def _raw_header_setdefault(
    raw_headers: list[tuple[bytes, bytes]], name: bytes, value: bytes
) -> list[tuple[bytes, bytes]]:
    if _raw_header_has(raw_headers, name):
        return raw_headers
    return [*raw_headers, (name.lower(), value)]


async def _send_json_response(
    send, status_code: int, body: dict, extra_headers: dict[str, str] | None = None
) -> None:
    raw = json.dumps(body).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(raw)).encode("latin-1")),
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    await send({"type": "http.response.start", "status": status_code, "headers": headers})
    await send({"type": "http.response.body", "body": raw, "more_body": False})


def _deps_from_scope(scope: dict) -> object | None:
    app_obj = scope.get("app")
    if app_obj is None:
        return None
    state = getattr(app_obj, "state", None)
    return getattr(state, "gateway_deps", None) if state is not None else None


def _is_builtin_route(raw_path_str: str, method: str, docs_enabled: bool | None = None) -> bool:
    if method.upper() != "GET":
        return False
    norm = raw_path_str.rstrip("/") or "/"
    if norm in _BUILTIN_PUBLIC_PATHS:
        return True
    active_docs = DOCS_ENABLED if docs_enabled is None else docs_enabled
    return bool(active_docs and norm in _BUILTIN_DOCS_PATHS)


def _is_https_scope(scope: dict) -> bool:
    if (scope.get("scheme") or "").lower() == "https":
        return True
    if is_trusted_proxy_peer_scope(scope):
        proto = _raw_header_get(scope.get("headers") or [], b"x-forwarded-proto")
        if proto:
            return proto.split(",")[0].strip().lower() == "https"
    return False


class RequestContextAndErrorBoundaryMiddleware:
    """Step 1 (outermost): request ID, W3C trace context, sanitized JSON logging, global 500 boundary."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or []
        inbound_id = _raw_header_get(raw_headers, b"x-request-id")
        request_id = (
            inbound_id
            if (inbound_id is not None and is_valid_request_id(inbound_id))
            else uuid.uuid4().hex
        )

        trace_id, span_id, trace_flags, tracestate = parse_or_start_trace(
            _raw_header_get(raw_headers, b"traceparent"),
            _raw_header_get(raw_headers, b"tracestate"),
        )

        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["trace_id"] = trace_id
        state["span_id"] = span_id
        state["trace_flags"] = trace_flags
        state["tracestate"] = tracestate
        state["middleware_trace"] = ["RequestContext"]

        client_ip = get_client_ip_from_scope(scope)
        raw_path_bytes = scope.get("raw_path")
        path_for_log = (
            raw_path_bytes.decode("latin-1", errors="replace")
            if raw_path_bytes
            else (scope.get("path") or "/")
        )
        raw_query = scope.get("query_string") or b""
        if raw_query:
            path_for_log += "?" + raw_query.decode("latin-1", errors="replace")

        method = scope.get("method") or "GET"
        start_time = time.perf_counter()
        response_started = False
        status_code = 500
        bytes_in = 0
        bytes_out = 0

        async def wrapped_receive():
            nonlocal bytes_in
            message = await receive()
            if message.get("type") == "http.request":
                bytes_in += len(message.get("body") or b"")
            return message

        async def wrapped_send(message):
            nonlocal response_started, status_code, bytes_out
            msg_type = message["type"]
            if msg_type == "http.response.start":
                response_started = True
                status_code = message["status"]
                hdrs = list(message.get("headers") or [])
                hdrs = _raw_header_set(hdrs, b"x-request-id", request_id.encode("latin-1"))
                hdrs = _raw_header_set(
                    hdrs,
                    b"traceparent",
                    format_traceparent(trace_id, span_id, trace_flags).encode("latin-1"),
                )
                message = {**message, "headers": hdrs}
            elif msg_type == "http.response.body":
                bytes_out += len(message.get("body") or b"")
            await send(message)

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        except Exception as exc:
            logger.error(
                "Unhandled gateway exception",
                exc_info=exc,
                extra={
                    "extra_fields": {
                        "request_id": request_id,
                        "trace_id": trace_id,
                        "client_ip": client_ip,
                        "method": method,
                        "path": path_for_log,
                        "error_type": type(exc).__name__,
                    }
                },
            )
            if not response_started:
                status_code = 500
                await _send_json_response(
                    wrapped_send,
                    500,
                    {"detail": "Internal Server Error", "request_id": request_id},
                )
            else:
                # Response already started; abort cleanly without sending a second status
                return

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        if state.get("is_builtin_route"):
            route_template = (scope.get("path") or "/").rstrip("/") or "/"
        elif "route_resolution" in state:
            prefix, cfg, _policy, _ = state["route_resolution"]
            if prefix:
                route_template = prefix if (cfg and cfg.get("exact")) else f"{prefix}/{{path}}"
            else:
                route_template = "unmatched"
        else:
            route_template = "rejected"

        proxy_telemetry = state.get("proxy_telemetry") or {}
        user_claims = state.get("user") or {}
        log_fields = {
            "request_id": request_id,
            "trace_id": trace_id,
            "client_ip": client_ip,
            "method": method,
            "route": route_template,
            "path": path_for_log,
            "status": status_code,
            "duration_ms": duration_ms,
            "user_id": str(user_claims["sub"]) if user_claims.get("sub") else None,
            "upstream": proxy_telemetry.get("upstream"),
            "upstream_status": proxy_telemetry.get("upstream_status"),
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "error_type": proxy_telemetry.get("error_type"),
            "retry_count": proxy_telemetry.get("retry_count", 0),
            "breaker_state": proxy_telemetry.get("breaker_state"),
            "user_agent": _raw_header_get(raw_headers, b"user-agent") or "",
            "referer": _raw_header_get(raw_headers, b"referer") or "",
            "host": _raw_header_get(raw_headers, b"host") or "",
            "x_forwarded_for": _raw_header_get(raw_headers, b"x-forwarded-for") or "",
        }
        msg = (
            f"{client_ip} | {sanitize_for_log(method)} {sanitize_for_log(path_for_log)} "
            f"| Status: {status_code} | {duration_ms}ms"
        )
        if status_code >= 500:
            logger.error(msg, extra={"extra_fields": log_fields})
        elif status_code >= 400 or duration_ms > 1000:
            logger.warning(msg, extra={"extra_fields": log_fields})
        else:
            logger.info(msg, extra={"extra_fields": log_fields})


class SecurityHeadersMiddleware:
    """Step 3: pure ASGI security headers via http.response.start wrapping (no body buffering)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        deps = _deps_from_scope(scope)
        docs_enabled = deps.settings.docs_enabled if deps is not None else DOCS_ENABLED  # type: ignore[attr-defined]
        hsts_enabled = deps.settings.hsts_enabled if deps is not None else HSTS_ENABLED  # type: ignore[attr-defined]
        hsts_max_age = deps.settings.hsts_max_age if deps is not None else HSTS_MAX_AGE  # type: ignore[attr-defined]

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("SecurityHeaders")
        path = (scope.get("path") or "/").lower()
        is_docs_page = docs_enabled and path in ("/docs", "/redoc")
        is_auth = path.startswith("/auth")
        send_hsts = hsts_enabled and _is_https_scope(scope)

        async def wrapped_send(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers") or [])
                # Prevent MIME-type sniffing on all responses
                hdrs = _raw_header_setdefault(hdrs, b"x-content-type-options", b"nosniff")
                # Prevent leaking paths/tokens via Referer on outbound navigations
                hdrs = _raw_header_setdefault(hdrs, b"referrer-policy", b"no-referrer")
                # Legacy clickjacking defense paired with CSP frame-ancestors
                hdrs = _raw_header_setdefault(hdrs, b"x-frame-options", b"DENY")

                if not is_docs_page:
                    hdrs = _raw_header_setdefault(
                        hdrs,
                        b"content-security-policy",
                        b"default-src 'none'; frame-ancestors 'none'",
                    )

                if is_auth:
                    hdrs = _raw_header_set(hdrs, b"cache-control", b"no-store")

                if send_hsts:
                    hdrs = _raw_header_set(
                        hdrs,
                        b"strict-transport-security",
                        f"max-age={hsts_max_age}; includeSubDomains".encode("latin-1"),
                    )

                message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, receive, wrapped_send)


class PathValidationMiddleware:
    """Step 4: canonical raw_path & header validation before policy lookup or proxying."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("PathValidation")
        req_id = state.get("request_id")
        client_ip = get_client_ip_from_scope(scope)
        raw_headers = scope.get("headers") or []

        hdr_ok, hdr_status, hdr_reason = validate_headers_and_host(raw_headers)
        if not hdr_ok:
            logger.warning(
                f"Rejected invalid headers ({hdr_reason}) | IP: {client_ip}",
                extra={"extra_fields": {"request_id": req_id}},
            )
            detail = (
                "Request Header Fields Too Large"
                if hdr_status == 431
                else "Invalid request headers"
            )
            await _send_json_response(send, hdr_status, {"detail": detail, "request_id": req_id})
            return

        if has_method_override_header(raw_headers):
            logger.warning(
                f"Rejected method override header | IP: {client_ip}",
                extra={"extra_fields": {"request_id": req_id}},
            )
            await _send_json_response(
                send,
                400,
                {"detail": "HTTP method override headers are not allowed", "request_id": req_id},
            )
            return

        path_ok, canonical_raw_path, reason = validate_raw_path(
            scope.get("raw_path"), scope.get("path") or "/"
        )
        if not path_ok:
            logger.warning(
                f"Rejected invalid path ({reason}) | IP: {client_ip} | path={sanitize_for_log(scope.get('path'))}",
                extra={"extra_fields": {"request_id": req_id}},
            )
            await _send_json_response(send, 400, {"detail": "Invalid path", "request_id": req_id})
            return

        deps = _deps_from_scope(scope)
        docs_enabled = deps.settings.docs_enabled if deps is not None else None  # type: ignore[attr-defined]
        routes_cfg = deps.routes_config if deps is not None else None  # type: ignore[attr-defined]

        method = (scope.get("method") or "GET").upper()
        state["canonical_raw_path"] = canonical_raw_path
        state["is_builtin_route"] = _is_builtin_route(
            canonical_raw_path, method, docs_enabled=docs_enabled
        )
        if not state["is_builtin_route"]:
            state["route_resolution"] = resolve_route(
                canonical_raw_path, method, routes_config=routes_cfg
            )

        await self.app(scope, receive, send)


class IPRateLimiterMiddleware:
    """Step 5: pure ASGI IP / auth rate limiter running on all HTTP routes."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("IPRateLimiter")

        profile = "general"
        if not state.get("is_builtin_route"):
            _prefix, cfg, _policy, _ = state["route_resolution"]
            if cfg:
                profile = cfg.get("rate_limit_profile", "general")

        err, rl_headers = await ip_rate_limit_scope(scope, profile=profile)
        if err is not None:
            st, body, hdrs = err
            await _send_json_response(send, st, body, hdrs)
            return

        state["rl_headers"] = rl_headers

        async def wrapped_send(message):
            if message["type"] == "http.response.start":
                final_rl = state.get("rl_headers") or {}
                if final_rl:
                    hdrs = list(message.get("headers") or [])
                    for k, v in final_rl.items():
                        hdrs = _raw_header_setdefault(
                            hdrs, k.lower().encode("latin-1"), v.encode("latin-1")
                        )
                    message = {**message, "headers": hdrs}
            await send(message)

        await self.app(scope, receive, wrapped_send)


class AuthenticationMiddleware:
    """Step 6: pure ASGI JWT signature, claims, denylist, and cutoff validation."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("Authentication")

        if state.get("is_builtin_route"):
            await self.app(scope, receive, send)
            return

        _prefix, cfg, method_policy, _ = state["route_resolution"]
        needs_auth = (
            cfg is None or method_policy is None or bool(method_policy.get("protected", True))
        )
        if needs_auth:
            err = await authenticate_scope(scope)
            if err is not None:
                st, body, hdrs = err
                await _send_json_response(send, st, body, hdrs)
                return

        await self.app(scope, receive, send)


class AuthorizationMiddleware:
    """Step 7: pure ASGI per-method default-deny & role authorization."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("Authorization")

        if state.get("is_builtin_route"):
            await self.app(scope, receive, send)
            return

        req_id = state.get("request_id")
        _prefix, cfg, method_policy, _ = state["route_resolution"]
        if cfg is None:
            await _send_json_response(
                send, 404, {"detail": "Route not found", "request_id": req_id}
            )
            return
        if method_policy is None:
            await _send_json_response(
                send, 405, {"detail": "Method not allowed", "request_id": req_id}
            )
            return

        if method_policy.get("protected", True):
            err = authorize_scope(scope, method_policy.get("roles"))
            if err is not None:
                st, body, hdrs = err
                await _send_json_response(send, st, body, hdrs)
                return

        await self.app(scope, receive, send)


class UserRateLimiterMiddleware:
    """Step 8: pure ASGI per-user tier rate limiter + most-restrictive header selection."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("UserRateLimiter")

        if not state.get("is_builtin_route"):
            _prefix, _cfg, method_policy, _ = state["route_resolution"]
            if method_policy and method_policy.get("protected", True):
                err, user_rl_headers = await user_rate_limit_scope(scope)
                if err is not None:
                    st, body, hdrs = err
                    await _send_json_response(send, st, body, hdrs)
                    return
                state["rl_headers"] = pick_most_restrictive_headers(
                    state.get("rl_headers") or {}, user_rl_headers
                )

        await self.app(scope, receive, send)


class ProxyDispatchMiddleware:
    """Step 9: routes built-in paths to FastAPI and all proxy paths to streaming forwarder."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state.setdefault("middleware_trace", []).append("Proxy")

        if state.get("is_builtin_route"):
            await self.app(scope, receive, send)
            return

        deps = _deps_from_scope(scope)
        upstream_cfgs = deps.upstream_configs if deps is not None else None  # type: ignore[attr-defined]
        upstream_reg = deps.upstream_registry if deps is not None else None  # type: ignore[attr-defined]
        max_resp_bytes = deps.settings.max_response_body_bytes if deps is not None else None  # type: ignore[attr-defined]
        internal_secret = deps.settings.internal_auth_secret if deps is not None else None  # type: ignore[attr-defined]

        prefix, cfg, method_policy, canonical_raw_path = state["route_resolution"]
        upstream_name, upstream_cfg = get_upstream_config(cfg, upstream_configs=upstream_cfgs)
        http_client = scope["app"].state.http_client

        await proxy_asgi_request(
            scope,
            receive,
            send,
            http_client=http_client,
            route_prefix=prefix,
            route_cfg=cfg,
            upstream_name=upstream_name,
            upstream_cfg=upstream_cfg,
            raw_path_str=canonical_raw_path,
            client_ip=get_client_ip_from_scope(scope),
            trusted_proxy_peer=is_trusted_proxy_peer_scope(scope),
            request_id=state["request_id"],
            trace_id=state["trace_id"],
            trace_flags=state["trace_flags"],
            tracestate=state.get("tracestate"),
            is_protected=bool(method_policy.get("protected", True)),
            user_claims=state.get("user"),
            rl_headers=state.get("rl_headers") or {},
            upstream_registry_override=upstream_reg,
            max_response_body_bytes_override=max_resp_bytes,
            internal_auth_secret_override=internal_secret,
        )
