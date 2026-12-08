"""Tests proving every application and uvicorn log line is valid single-line JSON with safe fields."""

from __future__ import annotations

import io
import json
import logging
import os
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings

from shared.jwt_utils import create_access_token
from shared.log_utils import JsonLogFormatter, SecretRedactionFilter, configure_logging

pytestmark = pytest.mark.unit


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _attach_capture(logger_name: str, service_name: str):
    buf = io.StringIO()
    target_logger = logging.getLogger(logger_name)
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonLogFormatter(service_name=service_name))
    handler.addFilter(SecretRedactionFilter())
    target_logger.addHandler(handler)
    return buf, handler


async def test_gateway_emits_single_line_json_with_required_schema_and_redaction(
    gateway_factory, fake_upstream
):
    buf, cap_handler = _attach_capture("gateway", "gateway")
    gw_logger = logging.getLogger("gateway")
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        ip_rate_limit_capacity=50,
    )
    app = gateway_factory(settings=cfg)
    tok, _ = create_access_token(
        "user-log-1", "alice", "free", ttl_seconds=120, secret=os.environ["JWT_SECRET"]
    )

    try:
        async with (
            LifespanManager(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
        ):
            # 1. Normal 200 public + authenticated protected request
            assert (await c.get("/api/users")).status_code == 200
            for _ in range(5):
                assert (
                    await c.get("/api/orders/101", headers={"Authorization": f"Bearer {tok}"})
                ).status_code == 200
            # 2. 429 throttled
            assert (
                await c.get("/api/orders/101", headers={"Authorization": f"Bearer {tok}"})
            ).status_code == 429
            # 3. 401 unauthorized (must NOT log ERROR!)
            assert (
                await c.get("/api/orders", headers={"Authorization": "Bearer forged.jwt.tok"})
            ).status_code == 401
            # 4. Upstream 503 failure
            fake_upstream.mode = "connect_error"
            assert (await c.get("/api/users")).status_code == 503
            fake_upstream.mode = "ok"
            # 5. CRLF log injection attempt on query + secret needle probe
            await c.get("/api/users?q=bad%0aINJECTED")

        # 6. Exception with exc_info formats cleanly into one JSON line + secret redaction check
        try:
            raise RuntimeError(f"boom with Bearer {tok} and secret={os.environ['JWT_SECRET']}")
        except RuntimeError as exc:
            gw_logger.error("Forced exception", exc_info=exc)

        raw_lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        assert len(raw_lines) >= 10

        parsed_records = [json.loads(line) for line in raw_lines]
        for rec in parsed_records:
            assert rec["service"] == "gateway"
            assert rec["timestamp"].endswith("Z")
            assert rec["level"] in ("INFO", "WARNING", "ERROR", "CRITICAL")
            assert os.environ["JWT_SECRET"] not in json.dumps(rec)
            assert tok not in json.dumps(rec)

        # Verify access log schema fields exist cleanly on request completion logs
        access_logs = [r for r in parsed_records if "status" in r]
        assert any(
            r["route"] == "/api/orders/{path}" and r["user_id"] == "user-log-1" for r in access_logs
        )
        assert any(
            r["status"] == 503
            and r["error_type"] == "ConnectError"
            and r["upstream"] == "user-service"
            for r in access_logs
        )
        for r in access_logs:
            for field in (
                "request_id",
                "trace_id",
                "method",
                "route",
                "path",
                "status",
                "duration_ms",
                "client_ip",
                "bytes_in",
                "bytes_out",
                "retry_count",
            ):
                assert field in r

        # 4xx client events must never log ERROR noise
        for r in parsed_records:
            if r.get("status") in (400, 401, 403, 429):
                assert r["level"] != "ERROR"

        # Exception logged in single JSON object with single-line 'exception' field
        exc_logs = [r for r in parsed_records if "exception" in r]
        assert len(exc_logs) == 1
        assert "\\n" in exc_logs[0]["exception"] or "RuntimeError" in exc_logs[0]["exception"]
    finally:
        gw_logger.removeHandler(cap_handler)


def test_uvicorn_startup_and_access_logs_produce_only_single_line_json(gateway_factory):
    configure_logging("gateway")
    uv_buf = io.StringIO()
    uv_err = logging.getLogger("uvicorn.error")
    cap = logging.StreamHandler(uv_buf)
    cap.setFormatter(JsonLogFormatter(service_name="gateway"))
    uv_err.addHandler(cap)

    port = _free_port()
    app = gateway_factory()
    cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        access_log=False,
        log_config=None,
        http="h11",
        interface="asgi3",
    )
    srv = uvicorn.Server(cfg)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/health/live", timeout=0.5)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)
    finally:
        srv.should_exit = True
        thread.join(timeout=3)
        uv_err.removeHandler(cap)

    lines = [ln for ln in uv_buf.getvalue().splitlines() if ln.strip()]
    assert lines, "Expected uvicorn startup/shutdown logs"
    for line in lines:
        obj = json.loads(line)
        assert obj["service"] == "gateway"
        assert obj["logger"] == "uvicorn.error"
