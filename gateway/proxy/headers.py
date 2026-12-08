from urllib.parse import urlparse

from proxy.tracing import format_traceparent
from shared.internal_auth import INTERNAL_AUTH_SECRET

HOP_BY_HOP_HEADERS = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"proxy-connection",
    b"te",
    b"trailer",
    b"trailers",
    b"transfer-encoding",
    b"upgrade",
}

METHOD_OVERRIDE_HEADERS = {
    b"x-http-method-override",
    b"x-http-method",
    b"x-method-override",
}

IDENTITY_HEADER_EXACT = {
    b"x-user-id",
    b"x-user-role",
    b"x-internal-auth",
    b"x-real-ip",
}
IDENTITY_HEADER_PREFIXES = (b"x-user-", b"x-gateway-")

FORWARDING_STRIP_HEADERS = {
    b"x-forwarded-for",
    b"x-forwarded-proto",
    b"x-forwarded-host",
    b"x-forwarded-port",
    b"forwarded",
    b"traceparent",
    b"tracestate",
}

INTERNAL_UPSTREAM_HOSTS = {
    "user-service",
    "product-service",
    "order-service",
    "auth-service",
    "redis",
    "mongodb",
}


def has_upgrade_request(raw_headers: list[tuple[bytes, bytes]]) -> bool:
    for k, v in raw_headers:
        low_k = k.lower()
        if low_k == b"upgrade":
            return True
        if low_k == b"connection":
            tokens = {t.strip().lower() for t in v.split(b",") if t.strip()}
            if b"upgrade" in tokens:
                return True
    return False


def has_method_override_header(raw_headers: list[tuple[bytes, bytes]]) -> bool:
    return any(k.lower() in METHOD_OVERRIDE_HEADERS for k, _ in raw_headers)


def _connection_named_headers(raw_headers: list[tuple[bytes, bytes]]) -> set[bytes]:
    named: set[bytes] = set()
    for k, v in raw_headers:
        if k.lower() == b"connection":
            for tok in v.split(b","):
                cleaned = tok.strip().lower()
                if cleaned:
                    named.add(cleaned)
    return named


def strip_hop_by_hop_raw(raw_headers: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """Strip standard hop-by-hop headers AND any header named in Connection."""
    drop = HOP_BY_HOP_HEADERS | _connection_named_headers(raw_headers)
    return [(k, v) for k, v in raw_headers if k.lower() not in drop]


def strip_hop_by_hop_items(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Same hop-by-hop logic for httpx multi_items() (preserving repeated headers)."""
    raw = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in items]
    cleaned = strip_hop_by_hop_raw(raw)
    return [(k.decode("latin-1"), v.decode("latin-1")) for k, v in cleaned]


def _sanitize_header_val(val: str) -> str:
    return val.replace("\r", "").replace("\n", "")


def build_upstream_headers(
    raw_headers: list[tuple[bytes, bytes]],
    *,
    has_request_body: bool,
    client_ip: str,
    request_id: str,
    trace_id: str,
    span_id: str,
    trace_flags: str,
    tracestate: str | None,
    forwarding_headers: dict[str, str],
    is_protected: bool,
    user_claims: dict | None,
    internal_auth_secret: str | None = None,
) -> list[tuple[bytes, bytes]]:
    """
    Build upstream request headers as an ordered list of (bytes, bytes) tuples:
    - Preserves repeated headers (e.g., Cookie, Via).
    - Strips hop-by-hop, Host, method-override, inbound identity, and forwarding headers.
    - Re-adds trusted forwarding, W3C traceparent/tracestate, X-Request-ID, X-Internal-Auth,
      and (on protected routes only) X-User-Id & X-User-Role last.
    """
    after_hop = strip_hop_by_hop_raw(raw_headers)
    drop_exact = (
        {b"host"} | METHOD_OVERRIDE_HEADERS | IDENTITY_HEADER_EXACT | FORWARDING_STRIP_HEADERS
    )
    if not has_request_body:
        drop_exact.add(b"content-length")

    out: list[tuple[bytes, bytes]] = []
    has_accept_encoding = False
    for k, v in after_hop:
        low = k.lower()
        if low in drop_exact or any(low.startswith(p) for p in IDENTITY_HEADER_PREFIXES):
            continue
        if low == b"accept-encoding":
            has_accept_encoding = True
        out.append((low, v))

    # Avoid httpx auto-injecting gzip if client did not advertise Accept-Encoding
    if not has_accept_encoding:
        out.append((b"accept-encoding", b"identity"))

    # Forwarding & trace headers
    for fk, fv in forwarding_headers.items():
        out.append((fk.lower().encode("latin-1"), _sanitize_header_val(fv).encode("latin-1")))

    out.append((b"x-request-id", _sanitize_header_val(request_id).encode("latin-1")))
    out.append(
        (
            b"traceparent",
            format_traceparent(trace_id, span_id, trace_flags).encode("latin-1"),
        )
    )
    if tracestate:
        out.append((b"tracestate", _sanitize_header_val(tracestate).encode("latin-1")))

    # Internal auth & gateway-verified identity injected LAST
    out.append((b"x-real-ip", _sanitize_header_val(client_ip).encode("latin-1")))
    secret_val = INTERNAL_AUTH_SECRET if internal_auth_secret is None else internal_auth_secret
    out.append((b"x-internal-auth", secret_val.encode("latin-1")))
    if is_protected and user_claims:
        out.append((b"x-user-id", _sanitize_header_val(str(user_claims["sub"])).encode("latin-1")))
        out.append(
            (b"x-user-role", _sanitize_header_val(str(user_claims["role"])).encode("latin-1"))
        )

    return out


def sanitize_location_header(location_val: str, route_prefix: str | None) -> str | None:
    """
    Prevent internal hostname/port leakage in upstream 3xx Location headers.
    Rewrites internal targets to a relative path (prefixed with route_prefix when appropriate).
    """
    parsed = urlparse(location_val)
    if not parsed.scheme and not parsed.netloc:
        return location_val

    hostname = (parsed.hostname or "").lower()
    if hostname in INTERNAL_UPSTREAM_HOSTS or (
        hostname in ("127.0.0.1", "localhost") and parsed.port in (5051, 5052, 5053, 5054)
    ):
        path = parsed.path or "/"
        if route_prefix and not path.startswith(route_prefix):
            path = route_prefix.rstrip("/") + ("" if path == "/" else path)
        if parsed.query:
            path += f"?{parsed.query}"
        if parsed.fragment:
            path += f"#{parsed.fragment}"
        return path
    return location_val


def build_client_response_raw_headers(
    upstream_multi_items: list[tuple[str, str]],
    *,
    rl_headers: dict[str, str],
    route_prefix: str | None,
    status_code: int,
) -> list[tuple[bytes, bytes]]:
    """
    Build outgoing ASGI raw_headers preserving repeated headers (e.g. Set-Cookie, Vary).
    - Strips hop-by-hop and Server headers.
    - Pass-through Content-Encoding & Content-Length untouched when streaming raw bytes.
    - Never emits Content-Length on 204/1xx responses.
    - Sanitizes internal Location redirects.
    - Appends Via: 1.1 gateway and rate-limit headers.
    """
    cleaned = strip_hop_by_hop_items(upstream_multi_items)
    rl_lower = {k.lower().encode("latin-1"): v.encode("latin-1") for k, v in rl_headers.items()}
    forbid_cl = status_code == 204 or (100 <= status_code < 200)

    out: list[tuple[bytes, bytes]] = []
    for k, v in cleaned:
        low = k.lower()
        if low == "server":
            continue
        if low.encode("latin-1") in rl_lower:
            continue
        if forbid_cl and low == "content-length":
            continue
        if low == "location":
            rewritten = sanitize_location_header(v, route_prefix)
            if rewritten is not None:
                out.append((b"location", rewritten.encode("latin-1")))
            continue
        out.append((low.encode("latin-1"), v.encode("latin-1")))

    out.append((b"via", b"1.1 gateway"))
    for rk, rv in rl_lower.items():
        out.append((rk, rv))

    return out
