"""Controllable in-memory httpx upstream transport for unit & negative-mode testing."""

from __future__ import annotations

import asyncio
import gzip
import json
from dataclasses import dataclass, field
from typing import Any

import httpx


class _AsyncBytes(httpx.AsyncByteStream):
    """Async byte stream wrapper compatible with httpx AsyncClient(..., stream=True)."""

    def __init__(self, data: bytes = b""):
        self._data = data

    async def __aiter__(self):
        if self._data:
            yield self._data

    async def aclose(self) -> None:
        return None


def _json_response(
    status_code: int,
    payload: Any,
    *,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    request: httpx.Request | None = None,
) -> httpx.Response:
    raw = json.dumps(payload).encode("utf-8")
    hdrs: list[tuple[str, str]] = [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(raw))),
    ]
    if headers:
        items = headers.items() if isinstance(headers, dict) else headers
        hdrs.extend((k, v) for k, v in items)
    return httpx.Response(
        status_code=status_code,
        headers=hdrs,
        stream=_AsyncBytes(raw),
        request=request,
    )


class _AbortingByteStream(httpx.AsyncByteStream):
    """Yields initial chunk then drops the TCP stream with ReadError."""

    def __init__(self, first_chunk: bytes = b"partial-"):
        self._first_chunk = first_chunk

    async def __aiter__(self):
        yield self._first_chunk
        raise httpx.ReadError("Upstream connection reset mid-response")

    async def aclose(self) -> None:
        return None


class _ChunkedByteStream(httpx.AsyncByteStream):
    """Deterministic multi-chunk byte stream for streaming & disconnect tests."""

    def __init__(self, chunks: int, chunk_size: int, delay: float = 0.0):
        self._chunks = chunks
        self._chunk_size = chunk_size
        self._delay = delay
        self.closed = False

    async def __aiter__(self):
        payload = b"X" * self._chunk_size
        for _ in range(self._chunks):
            if self._delay > 0:
                await asyncio.sleep(self._delay)
            yield payload

    async def aclose(self) -> None:
        self.closed = True


@dataclass
class FakeUpstreamTransport(httpx.AsyncBaseTransport):
    """
    In-memory httpx transport that records every request and injects configurable
    upstream failures (connect refused, connect/read timeout, mid-stream abort, 5xx, etc.).
    """

    received_requests: list[dict[str, Any]] = field(default_factory=list)
    mode: str = "ok"
    flaky_remaining: int = 0
    hang_seconds: float = 0.0
    stream_chunks: int = 8
    stream_chunk_bytes: int = 1024
    stream_delay: float = 0.0
    custom_status: int = 200
    custom_json: dict[str, Any] | None = None

    def reset(self) -> None:
        self.received_requests.clear()
        self.mode = "ok"
        self.flaky_remaining = 0
        self.hang_seconds = 0.0
        self.stream_chunks = 8
        self.stream_chunk_bytes = 1024
        self.stream_delay = 0.0
        self.custom_status = 200
        self.custom_json = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = b""
        if isinstance(request.stream, httpx.AsyncByteStream):
            async for chunk in request.stream:
                body += chunk
        elif isinstance(request.stream, httpx.SyncByteStream):
            body = b"".join(request.stream)

        self.received_requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "raw_path": request.url.raw_path.decode("latin-1"),
                "query": request.url.query.decode("latin-1"),
                "headers": list(request.headers.multi_items()),
                "body": body,
            }
        )

        if self.mode == "connect_error":
            raise httpx.ConnectError("Connection refused", request=request)
        if self.mode == "connect_timeout":
            raise httpx.ConnectTimeout("Timed out connecting", request=request)
        if self.mode == "read_timeout":
            raise httpx.ReadTimeout("Timed out reading response headers", request=request)
        if self.mode == "pool_timeout":
            raise httpx.PoolTimeout("Upstream connection pool exhausted", request=request)
        if self.mode == "protocol_error":
            raise httpx.RemoteProtocolError("Malformed upstream HTTP framing", request=request)
        if self.mode == "midstream_drop":
            return httpx.Response(
                status_code=200,
                headers=[(b"content-type", b"application/octet-stream")],
                stream=_AbortingByteStream(b'{"partial": true'),
                request=request,
            )

        if self.hang_seconds > 0:
            await asyncio.sleep(self.hang_seconds)

        if self.flaky_remaining > 0:
            self.flaky_remaining -= 1
            return _json_response(
                503,
                {"err": "transient-503"},
                headers={"Retry-After": "0"},
                request=request,
            )

        path = request.url.path
        if path == "/gzip":
            raw_text = ("hello-gzip-" * 20).encode("utf-8")
            gz_body = gzip.compress(raw_text)
            return httpx.Response(
                status_code=200,
                stream=_AsyncBytes(gz_body),
                headers=[
                    ("Content-Encoding", "gzip"),
                    ("Content-Type", "text/plain"),
                    ("Content-Length", str(len(gz_body))),
                    ("Set-Cookie", "sid=abc; Path=/; HttpOnly"),
                    ("Set-Cookie", "prefs=dark; Path=/"),
                    ("Vary", "Origin"),
                    ("Vary", "Accept-Encoding"),
                    ("Via", "1.1 upstream"),
                    ("X-Upstream-Temp", "temp-hop"),
                    ("Connection", "X-Upstream-Temp"),
                    ("Server", "secret-uvicorn-0.1"),
                ],
                request=request,
            )

        if path == "/204":
            return httpx.Response(status_code=204, stream=_AsyncBytes(), request=request)

        if path == "/redirect-internal":
            return httpx.Response(
                status_code=302,
                stream=_AsyncBytes(),
                headers={"Location": "http://order-service:5053/101?view=full"},
                request=request,
            )

        if path == "/500":
            return _json_response(500, {"err": "upstream"}, request=request)

        if path == "/502":
            return _json_response(502, {"err": "bad-gateway-up"}, request=request)

        if path == "/stream":
            return httpx.Response(
                status_code=200,
                headers={"Content-Type": "application/octet-stream"},
                stream=_ChunkedByteStream(
                    chunks=self.stream_chunks,
                    chunk_size=self.stream_chunk_bytes,
                    delay=self.stream_delay,
                ),
                request=request,
            )

        if self.custom_json is not None or self.custom_status != 200:
            return _json_response(
                self.custom_status,
                self.custom_json if self.custom_json is not None else {"status": "custom"},
                request=request,
            )

        return _json_response(
            200,
            {
                "method": request.method,
                "raw_path": request.url.raw_path.decode("latin-1").split("?", 1)[0],
                "raw_query": request.url.query.decode("latin-1"),
                "headers": list(request.headers.multi_items()),
                "body": body.decode("utf-8", errors="replace"),
            },
            request=request,
        )
