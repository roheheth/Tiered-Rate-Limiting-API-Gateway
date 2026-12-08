import asyncio
import contextlib
import json
import os
import time
from typing import Any

import httpx
from logger import logger

from proxy.headers import (
    build_client_response_raw_headers,
    build_upstream_headers,
    has_upgrade_request,
)
from proxy.resilience import (
    BulkheadFullError,
    CircuitOpenError,
    ClientDisconnectedError,
    GatewayProxyError,
    MalformedFramingError,
    PayloadTooLargeError,
    ResponseTooLargeError,
    TotalDeadlineExceededError,
    UpgradeUnsupportedError,
    full_jitter_backoff,
    map_upstream_error,
    upstream_registry,
)
from proxy.tracing import compute_forwarding_headers, next_attempt_span_id
from shared.log_utils import sanitize_for_log

MAX_RESPONSE_BODY_BYTES = int(os.getenv("MAX_RESPONSE_BODY_BYTES", "0"))
_NO_BODY_METHODS = {"GET", "HEAD", "DELETE"}
_RETRYABLE_STATUSES = {502, 503, 504}


def _parse_framing_headers(
    raw_headers: list[tuple[bytes, bytes]], method: str
) -> tuple[bool, int | None]:
    """
    Validate Content-Length & Transfer-Encoding for request smuggling defense.
    Returns (has_body, parsed_content_length_or_none).
    """
    cl_values: list[bytes] = []
    te_values: list[bytes] = []
    for k, v in raw_headers:
        low = k.lower()
        if low == b"content-length":
            cl_values.append(v.strip())
        elif low == b"transfer-encoding":
            te_values.append(v.strip().lower())

    if cl_values and te_values:
        raise MalformedFramingError("Conflicting Content-Length and Transfer-Encoding")

    if len(cl_values) > 1:
        # Reject multiple Content-Length headers to prevent smuggling differentials
        raise MalformedFramingError("Multiple Content-Length headers")

    if cl_values:
        raw_cl = cl_values[0].decode("latin-1", errors="ignore")
        if not raw_cl.isdigit():
            raise MalformedFramingError("Invalid Content-Length")
        cl = int(raw_cl)
        return (cl > 0), cl

    if te_values:
        for tv in te_values:
            codings = [c.strip() for c in tv.split(b",") if c.strip()]
            if not codings or codings[-1] != b"chunked":
                raise MalformedFramingError("Unsupported Transfer-Encoding")
        return True, None

    if method.upper() in _NO_BODY_METHODS:
        return False, None

    return False, None


async def _stream_request_body(receive, max_bytes: int, eof_flag: list[bool] | None = None):
    """Stream incoming ASGI body chunks lazily while enforcing max_bytes limit."""
    total = 0
    while True:
        msg = await receive()
        msg_type = msg.get("type")
        if msg_type == "http.disconnect":
            if eof_flag is not None:
                eof_flag[0] = True
            raise ClientDisconnectedError("Client disconnected while uploading body")
        if msg_type != "http.request":
            continue
        chunk = msg.get("body", b"")
        if chunk:
            total += len(chunk)
            if total > max_bytes:
                raise PayloadTooLargeError(f"Request body exceeded {max_bytes} bytes")
            yield chunk
        if not msg.get("more_body", False):
            if eof_flag is not None:
                eof_flag[0] = True
            break


async def _watch_client_disconnect(receive) -> None:
    """Wait until ASGI signals client disconnect."""
    while True:
        msg = await receive()
        if msg.get("type") == "http.disconnect":
            return


async def _stream_response_body(
    upstream_resp: httpx.Response,
    receive,
    send,
    *,
    deadline_mono: float,
    watch_disconnect: bool,
) -> None:
    """Stream upstream raw chunks to client while watching total deadline and client disconnect."""
    raw_iter = upstream_resp.aiter_raw().__aiter__()
    disconnect_task = (
        asyncio.create_task(_watch_client_disconnect(receive)) if watch_disconnect else None
    )
    streamed_bytes = 0

    async def _next_chunk() -> bytes:
        return await raw_iter.__anext__()

    try:
        while True:
            remaining = deadline_mono - time.monotonic()
            if remaining <= 0:
                raise TotalDeadlineExceededError("Total deadline exceeded during response stream")

            next_chunk_task: asyncio.Task[bytes] = asyncio.create_task(_next_chunk())
            wait_tasks: set[asyncio.Task[Any]] = {next_chunk_task}
            if disconnect_task is not None:
                wait_tasks.add(disconnect_task)

            done, _ = await asyncio.wait(
                wait_tasks,
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )

            if disconnect_task is not None and disconnect_task in done:
                next_chunk_task.cancel()
                await asyncio.gather(next_chunk_task, return_exceptions=True)
                raise ClientDisconnectedError("Client disconnected while streaming response")

            if next_chunk_task not in done:
                next_chunk_task.cancel()
                await asyncio.gather(next_chunk_task, return_exceptions=True)
                raise TotalDeadlineExceededError("Total deadline exceeded during response stream")

            try:
                chunk = next_chunk_task.result()
            except StopAsyncIteration:
                break

            if not chunk:
                continue
            if MAX_RESPONSE_BODY_BYTES > 0:
                streamed_bytes += len(chunk)
                if streamed_bytes > MAX_RESPONSE_BODY_BYTES:
                    raise ResponseTooLargeError(
                        "Streamed response exceeded MAX_RESPONSE_BODY_BYTES"
                    )

            await send({"type": "http.response.body", "body": chunk, "more_body": True})

        await send({"type": "http.response.body", "body": b"", "more_body": False})
    finally:
        if disconnect_task is not None and not disconnect_task.done():
            disconnect_task.cancel()
            await asyncio.gather(disconnect_task, return_exceptions=True)
        aclose = getattr(raw_iter, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(Exception):
                await aclose()


async def _send_json_error(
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


def _build_target_url(target_base: str, raw_suffix: str, raw_query: bytes) -> str:
    base = target_base.rstrip("/")
    suffix = raw_suffix if raw_suffix.startswith("/") else "/" + raw_suffix
    url = f"{base}{suffix}"
    if raw_query:
        url += "?" + raw_query.decode("latin-1")
    return url


def _compute_raw_suffix(raw_path_str: str, strip_prefix: str) -> str:
    if not strip_prefix:
        return raw_path_str or "/"
    if len(raw_path_str) >= len(strip_prefix):
        suffix = raw_path_str[len(strip_prefix) :]
    else:
        suffix = raw_path_str
    return suffix or "/"


async def proxy_asgi_request(
    scope: dict,
    receive,
    send,
    *,
    http_client: httpx.AsyncClient,
    route_prefix: str,
    route_cfg: dict,
    upstream_name: str,
    upstream_cfg: dict,
    raw_path_str: str,
    client_ip: str,
    trusted_proxy_peer: bool,
    request_id: str,
    trace_id: str,
    trace_flags: str,
    tracestate: str | None,
    is_protected: bool,
    user_claims: dict | None,
    rl_headers: dict[str, str],
    upstream_registry_override: Any = None,
    max_response_body_bytes_override: int | None = None,
    internal_auth_secret_override: str | None = None,
) -> None:
    raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
    method = (scope.get("method") or "GET").upper()

    if has_upgrade_request(raw_headers):
        st, body, hdrs = map_upstream_error(
            UpgradeUnsupportedError(),
            request_id=request_id,
        )
        await _send_json_error(send, st, body, {**rl_headers, **hdrs})
        return

    max_body_bytes = int(route_cfg.get("max_body_bytes", upstream_cfg["max_body_bytes"]))

    try:
        has_body, content_len = _parse_framing_headers(raw_headers, method)
        if content_len is not None and content_len > max_body_bytes:
            raise PayloadTooLargeError(f"Content-Length {content_len} > {max_body_bytes}")
    except GatewayProxyError as exc:
        st, body, hdrs = map_upstream_error(exc, request_id=request_id)
        await _send_json_error(send, st, body, {**rl_headers, **hdrs})
        return

    registry = (
        upstream_registry if upstream_registry_override is None else upstream_registry_override
    )
    state = registry.get(upstream_name, upstream_cfg)
    state.record_new_request()
    telemetry = scope.setdefault("state", {}).setdefault(
        "proxy_telemetry",
        {
            "upstream": upstream_name,
            "upstream_status": None,
            "error_type": None,
            "retry_count": 0,
            "breaker_state": state.breaker.state,
        },
    )

    can_call, _is_probe = state.breaker.allow_request()
    if not can_call:
        state.error_count += 1
        telemetry["error_type"] = "CircuitOpenError"
        telemetry["breaker_state"] = state.breaker.state
        st, body, hdrs = map_upstream_error(
            CircuitOpenError(state.breaker.retry_after_seconds()),
            request_id=request_id,
        )
        await _send_json_error(send, st, body, {**rl_headers, **hdrs})
        return

    # Acquire per-upstream bulkhead slot with bounded queue wait
    acquired = False
    try:
        await asyncio.wait_for(state.semaphore.acquire(), timeout=state.queue_timeout_sec)
        acquired = True
        state.in_flight += 1
    except TimeoutError:
        state.error_count += 1
        telemetry["error_type"] = "BulkheadFullError"
        telemetry["breaker_state"] = state.breaker.state
        st, body, hdrs = map_upstream_error(BulkheadFullError(retry_after=1), request_id=request_id)
        await _send_json_error(send, st, body, {**rl_headers, **hdrs})
        return

    strip_prefix = route_cfg.get("strip_prefix", route_prefix)
    raw_suffix = _compute_raw_suffix(raw_path_str, strip_prefix)
    target_url = _build_target_url(
        route_cfg["target"], raw_suffix, scope.get("query_string") or b""
    )
    forwarding_headers = compute_forwarding_headers(
        scope, raw_headers, trusted_proxy_peer=trusted_proxy_peer, peer_ip=client_ip
    )

    timeouts_cfg = upstream_cfg["timeouts"]
    total_deadline = float(timeouts_cfg["total_deadline"])
    deadline_mono = time.monotonic() + total_deadline

    retries_cfg = upstream_cfg["retries"]
    retryable_methods = set(route_cfg.get("retry_methods", retries_cfg["idempotent_methods"]))
    can_retry_method = (method in retryable_methods) and not has_body
    max_attempts = int(retries_cfg["max_attempts"]) if can_retry_method else 1

    response_started = False
    upstream_resp: httpx.Response | None = None

    try:
        for attempt in range(1, max_attempts + 1):
            remaining_deadline = deadline_mono - time.monotonic()
            if remaining_deadline <= 0:
                raise TotalDeadlineExceededError("Total request deadline exceeded")

            attempt_span_id = next_attempt_span_id()
            upstream_headers = build_upstream_headers(
                raw_headers,
                has_request_body=has_body,
                client_ip=client_ip,
                request_id=request_id,
                trace_id=trace_id,
                span_id=attempt_span_id,
                trace_flags=trace_flags,
                tracestate=tracestate,
                forwarding_headers=forwarding_headers,
                is_protected=is_protected,
                user_claims=user_claims,
                internal_auth_secret=internal_auth_secret_override,
            )

            body_eof = [not has_body]
            body_stream = (
                _stream_request_body(receive, max_body_bytes, body_eof) if has_body else None
            )
            req = http_client.build_request(
                method=method,
                url=target_url,
                headers=upstream_headers,
                content=body_stream,
            )
            req.extensions["timeout"] = {
                "connect": min(float(timeouts_cfg["connect"]), remaining_deadline),
                "read": min(float(timeouts_cfg["read"]), remaining_deadline),
                "write": min(float(timeouts_cfg["write"]), remaining_deadline),
                "pool": min(float(timeouts_cfg["pool"]), remaining_deadline),
            }

            try:
                upstream_resp = await asyncio.wait_for(
                    http_client.send(req, stream=True),
                    timeout=remaining_deadline,
                )
            except TimeoutError as exc:
                raise TotalDeadlineExceededError(
                    "Total deadline exceeded waiting for upstream"
                ) from exc
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                if can_retry_method and attempt < max_attempts and state.try_consume_retry_budget():
                    delay = full_jitter_backoff(
                        attempt,
                        float(retries_cfg["backoff_base_sec"]),
                        float(retries_cfg["backoff_max_sec"]),
                    )
                    if (time.monotonic() + delay) < deadline_mono:
                        await asyncio.sleep(delay)
                        continue
                raise exc

            # Retryable upstream 502/503/504 BEFORE sending any bytes to client
            if (
                upstream_resp.status_code in _RETRYABLE_STATUSES
                and can_retry_method
                and attempt < max_attempts
                and state.try_consume_retry_budget()
            ):
                ra_header = upstream_resp.headers.get("retry-after", "")
                await upstream_resp.aclose()
                upstream_resp = None

                delay = full_jitter_backoff(
                    attempt,
                    float(retries_cfg["backoff_base_sec"]),
                    float(retries_cfg["backoff_max_sec"]),
                )
                if ra_header.strip().isdigit():
                    delay = max(delay, float(ra_header.strip()))

                if (time.monotonic() + delay) < deadline_mono:
                    await asyncio.sleep(delay)
                    continue
                # Cannot sleep past deadline; re-issue? No, fall through? Actually if we closed upstream_resp,
                # raise TotalDeadlineExceededError or don't close unless we sleep!
                raise TotalDeadlineExceededError("Retry backoff exceeds remaining request deadline")

            # Check optional max response size early from Content-Length
            effective_max_resp = (
                MAX_RESPONSE_BODY_BYTES
                if max_response_body_bytes_override is None
                else max_response_body_bytes_override
            )
            if effective_max_resp > 0:
                resp_cl = upstream_resp.headers.get("content-length")
                if (
                    resp_cl
                    and resp_cl.strip().isdigit()
                    and int(resp_cl.strip()) > effective_max_resp
                ):
                    raise ResponseTooLargeError(
                        "Upstream Content-Length exceeds MAX_RESPONSE_BODY_BYTES"
                    )

            # Record breaker success/failure based on upstream status (5xx counts as failure, 4xx does not)
            telemetry["upstream_status"] = upstream_resp.status_code
            telemetry["retry_count"] = attempt - 1
            if upstream_resp.status_code >= 500:
                state.error_count += 1
                state.breaker.record_failure(f"Upstream HTTP {upstream_resp.status_code}")
            else:
                state.breaker.record_success()
            telemetry["breaker_state"] = state.breaker.state

            resp_raw_headers = build_client_response_raw_headers(
                upstream_resp.headers.multi_items(),
                rl_headers=rl_headers,
                route_prefix=route_prefix,
                status_code=upstream_resp.status_code,
            )

            bodiless = (
                method == "HEAD"
                or upstream_resp.status_code == 204
                or upstream_resp.status_code == 304
                or (100 <= upstream_resp.status_code < 200)
            )

            await send(
                {
                    "type": "http.response.start",
                    "status": upstream_resp.status_code,
                    "headers": resp_raw_headers,
                }
            )
            response_started = True

            if bodiless:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return

            await _stream_response_body(
                upstream_resp,
                receive,
                send,
                deadline_mono=deadline_mono,
                watch_disconnect=body_eof[0],
            )
            return

    except ClientDisconnectedError:
        telemetry["error_type"] = "ClientDisconnectedError"
        logger.debug(
            f"Client disconnected | IP: {client_ip} | {sanitize_for_log(raw_path_str)}",
            extra={"extra_fields": {"request_id": request_id, "trace_id": trace_id}},
        )
        return
    except Exception as exc:
        telemetry["error_type"] = type(exc).__name__
        if isinstance(exc, (PayloadTooLargeError, MalformedFramingError)):
            # Client payload error, not an upstream failure
            logger.warning(
                f"Client payload error | IP: {client_ip} | error_type={type(exc).__name__}",
                extra={"extra_fields": {"request_id": request_id, "trace_id": trace_id}},
            )
        else:
            state.error_count += 1
            state.breaker.record_failure(exc)
            telemetry["breaker_state"] = state.breaker.state
            logger.error(
                f"Proxy failure | IP: {client_ip} | upstream={upstream_name} | error_type={type(exc).__name__}",
                extra={"extra_fields": {"request_id": request_id, "trace_id": trace_id}},
            )

        if response_started:
            # Headers already sent; abort cleanly without sending a broken second status
            return

        status_code, err_body, err_headers = map_upstream_error(exc, request_id=request_id)
        await _send_json_error(send, status_code, err_body, {**rl_headers, **err_headers})
    finally:
        if upstream_resp is not None:
            with contextlib.suppress(Exception):
                await upstream_resp.aclose()
        if acquired:
            state.in_flight = max(0, state.in_flight - 1)
            state.semaphore.release()
