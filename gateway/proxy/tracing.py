import ipaddress
import os
import re
import secrets

TRACESTATE_MAX_BYTES = int(os.getenv("TRACESTATE_MAX_BYTES", "512"))

_TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ALL_ZERO_32 = "0" * 32
_ALL_ZERO_16 = "0" * 16


def _strip_crlf(value: str) -> str:
    return value.replace("\r", "").replace("\n", "").strip()


def parse_or_start_trace(
    raw_traceparent: str | None, raw_tracestate: str | None
) -> tuple[str, str, str, str | None]:
    """
    Parse and validate W3C traceparent strictly.
    Returns (trace_id, span_id, flags, tracestate_or_none).
    - Valid inbound traceparent: keep trace_id, generate new span_id, keep tracestate (capped).
    - Absent or invalid traceparent: start new trace_id and drop tracestate.
    """
    if raw_traceparent:
        candidate = _strip_crlf(raw_traceparent)
        m = _TRACEPARENT_RE.match(candidate)
        if m:
            version, trace_id, parent_id, flags = m.groups()
            if version != "ff" and trace_id != _ALL_ZERO_32 and parent_id != _ALL_ZERO_16:
                new_span = secrets.token_hex(8)
                clean_state = None
                if raw_tracestate:
                    ts = _strip_crlf(raw_tracestate)
                    if ts:
                        clean_state = ts[:TRACESTATE_MAX_BYTES]
                return trace_id, new_span, flags, clean_state

    return secrets.token_hex(16), secrets.token_hex(8), "01", None


def format_traceparent(trace_id: str, span_id: str, flags: str) -> str:
    return f"00-{trace_id}-{span_id}-{flags}"


def next_attempt_span_id() -> str:
    return secrets.token_hex(8)


def compute_forwarding_headers(
    scope: dict,
    raw_headers: list[tuple[bytes, bytes]],
    trusted_proxy_peer: bool,
    peer_ip: str,
) -> dict[str, str]:
    """
    Build safe X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host, X-Forwarded-Port.
    Untrusted peers have any client-supplied X-Forwarded-* replaced cleanly.
    """
    hdr_map: dict[bytes, list[str]] = {}
    for k, v in raw_headers:
        hdr_map.setdefault(k.lower(), []).append(v.decode("latin-1", errors="ignore"))

    # 1. X-Forwarded-For
    if trusted_proxy_peer:
        valid_chain: list[str] = []
        raw_xff = ", ".join(hdr_map.get(b"x-forwarded-for", []))
        for item in raw_xff.split(","):
            cand = _strip_crlf(item)
            if not cand:
                continue
            try:
                ipaddress.ip_address(cand)
                valid_chain.append(cand)
            except ValueError:
                valid_chain = []
                break
        valid_chain.append(peer_ip)
        xff_out = ", ".join(valid_chain)
    else:
        xff_out = peer_ip

    # 2. X-Forwarded-Proto
    scheme = (scope.get("scheme") or "http").lower()
    if scheme not in ("http", "https"):
        scheme = "http"
    if trusted_proxy_peer and b"x-forwarded-proto" in hdr_map:
        cand_proto = _strip_crlf(hdr_map[b"x-forwarded-proto"][0].split(",")[0]).lower()
        if cand_proto in ("http", "https"):
            scheme = cand_proto

    # 3. X-Forwarded-Host & X-Forwarded-Port
    host_header = _strip_crlf(hdr_map.get(b"host", [""])[0])
    if trusted_proxy_peer and b"x-forwarded-host" in hdr_map:
        cand_host = _strip_crlf(hdr_map[b"x-forwarded-host"][0].split(",")[0])
        if cand_host and "/" not in cand_host and "@" not in cand_host:
            host_header = cand_host

    server = scope.get("server")
    default_port = "443" if scheme == "https" else "80"
    port_out = str(server[1]) if (server and len(server) >= 2 and server[1]) else default_port
    if ":" in host_header and not host_header.endswith("]"):
        maybe_port = host_header.rsplit(":", 1)[-1]
        if maybe_port.isdigit():
            port_out = maybe_port
    if trusted_proxy_peer and b"x-forwarded-port" in hdr_map:
        cand_port = _strip_crlf(hdr_map[b"x-forwarded-port"][0].split(",")[0])
        if cand_port.isdigit() and 1 <= int(cand_port) <= 65535:
            port_out = cand_port

    out = {
        "X-Forwarded-For": xff_out,
        "X-Forwarded-Proto": scheme,
        "X-Forwarded-Port": port_out,
    }
    if host_header:
        out["X-Forwarded-Host"] = host_header
    return out
