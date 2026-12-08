"""Multi-service ASGI router allowing the gateway to talk to real service apps in-process."""

from __future__ import annotations

from typing import Any

import httpx


class InProcessServicesTransport(httpx.AsyncBaseTransport):
    """Dispatch upstream httpx calls by URL host/port directly to mounted ASGI apps."""

    def __init__(self, targets: dict[str, Any]):
        self._transports: dict[str, httpx.ASGITransport] = {
            host_key: httpx.ASGITransport(app=app_obj) for host_key, app_obj in targets.items()
        }

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        netloc = request.url.netloc.decode("ascii", errors="ignore").lower()
        host = (request.url.host or "").lower()
        transport = self._transports.get(netloc) or self._transports.get(host)
        if transport is None:
            raise httpx.ConnectError(f"Unmapped in-process upstream: {netloc}", request=request)
        return await transport.handle_async_request(request)

    async def aclose(self) -> None:
        for t in self._transports.values():
            await t.aclose()
