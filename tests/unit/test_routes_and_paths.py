"""Parametrized unit tests for route matching, segment boundaries, default-deny, and path traversal."""

from __future__ import annotations

import os
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn
from routes.routes_config import has_path_traversal, resolve_route, validate_raw_path

from shared.jwt_utils import create_access_token

pytestmark = pytest.mark.unit


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _live_inprocess_gateway(app_obj):
    port = _free_port()
    cfg = uvicorn.Config(
        app_obj,
        host="127.0.0.1",
        port=port,
        log_level="error",
        http="h11",
        interface="asgi3",
    )
    srv = uvicorn.Server(cfg)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.02)
    try:
        yield port
    finally:
        srv.should_exit = True
        thread.join(timeout=3)


@pytest.mark.parametrize(
    "path,method,expected_prefix,expected_protected",
    [
        ("/api/products", "GET", "/api/products", False),
        ("/API/Products/123", "GET", "/api/products", False),
        ("/api/products/", "POST", "/api/products", True),
        ("/api/orders/101", "GET", "/api/orders", True),
        ("/auth/login", "POST", "/auth/login", False),
        ("/auth/register", "POST", "/auth/register", False),
        ("/auth/users", "GET", "/auth/users", True),
        ("/auth/users/abc/role", "PATCH", "/auth/users", True),
    ],
)
def test_resolve_route_matches_prefix_and_method_policy(
    path: str, method: str, expected_prefix: str, expected_protected: bool
):
    prefix, _cfg, policy, _ = resolve_route(path, method)
    assert prefix == expected_prefix
    assert policy is not None
    assert policy["protected"] is expected_protected


@pytest.mark.parametrize(
    "path,method",
    [
        ("/api/productsX", "GET"),
        ("/api/users_admin", "GET"),
        ("/api/orders2/1", "GET"),
        ("/unknown/route", "GET"),
        ("/auth/login/extra", "POST"),
    ],
)
def test_resolve_route_segment_boundary_and_unknown_routes(path: str, method: str):
    prefix, cfg, policy, _ = resolve_route(path, method)
    assert prefix is None
    assert cfg is None
    assert policy is None


@pytest.mark.parametrize(
    "path,method",
    [
        ("/api/orders", "PATCH"),
        ("/api/users", "PATCH"),
        ("/api/products", "PATCH"),
        ("/auth/login", "GET"),
        ("/auth/users", "DELETE"),
    ],
)
def test_resolve_route_unlisted_method_default_deny(path: str, method: str):
    prefix, cfg, policy, _ = resolve_route(path, method)
    assert prefix is not None
    assert cfg is not None
    assert policy is None


@pytest.mark.parametrize(
    "bad_path",
    [
        "/api/users/../x",
        "/api/users/%2e%2e/x",
        "/api/users/%2E%2e/x",
        "/api/users/%252e%252e/x",
        "/api/users/.",
        "/api/users/a%2fb",
        "/api/users/a%5cb",
        "/api/users//x",
        "/api/users/x;jsessionid=1",
        "/api/users/%zz",
        "/api/users/%00",
        "/api/users/" + ("a" * 2050),
    ],
)
def test_has_path_traversal_and_validate_raw_path_rejects(bad_path: str):
    if "%2e" in bad_path.lower() or ".." in bad_path or "%5c" in bad_path.lower():
        assert has_path_traversal(bad_path) is True
    ok, _, _reason = validate_raw_path(bad_path.encode("latin-1"), bad_path)
    assert ok is False


@pytest.mark.parametrize(
    "bad_raw_target",
    [
        "/api/users/../x",
        "/api/users/%2e%2e/x",
        "/api/users/%2E%2e/x",
        "/api/users/%252e%252e/x",
        "/api/users/.",
        "/api/users/a%2fb",
        "/api/users/a%5cb",
        "/api/users//x",
        "/api/users/x;jsessionid=1",
        "/api/users/%zz",
        "/api/users/%00",
        "/api/users/" + ("a" * 2050),
    ],
)
def test_raw_socket_path_traversal_returns_400_zero_upstream(
    gateway_factory, fake_upstream, bad_raw_target: str
):
    app = gateway_factory()
    with _live_inprocess_gateway(app) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            req = (
                f"GET {bad_raw_target} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ).encode("latin-1")
            s.sendall(req)
            raw_resp = b""
            while chunk := s.recv(4096):
                raw_resp += chunk
        status_line = raw_resp.split(b"\r\n", 1)[0]
        assert b"400" in status_line, f"Target {bad_raw_target!r} returned {status_line!r}"

    assert len(fake_upstream.received_requests) == 0


def test_raw_socket_absolute_uri_bad_host_override_and_encoded_passthrough(
    gateway_factory, fake_upstream
):
    app = gateway_factory()
    with _live_inprocess_gateway(app) as port:
        # 1. Absolute-form request-target -> 400
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                b"GET http://evil.example/api/users HTTP/1.1\r\n"
                b"Host: evil.example\r\nConnection: close\r\n\r\n"
            )
            assert b"400" in s.recv(4096).split(b"\r\n", 1)[0]

        # 2. Malformed Host header -> 400
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                b"GET /api/users HTTP/1.1\r\nHost: user@evil.com\r\nConnection: close\r\n\r\n"
            )
            assert b"400" in s.recv(4096).split(b"\r\n", 1)[0]

        # 3. X-HTTP-Method-Override -> 400
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            s.sendall(
                f"GET /api/users HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "X-HTTP-Method-Override: DELETE\r\nConnection: close\r\n\r\n".encode("latin-1")
            )
            assert b"400" in s.recv(4096).split(b"\r\n", 1)[0]

        assert len(fake_upstream.received_requests) == 0

        # 4. Encoded benign characters + ordered repeated query string round-trip verbatim
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=5.0) as c:
            ok_res = c.get("/api/users/Alice%20Smith%2B1/%E2%9C%93?tag=a&tag=b&order=1")
            assert ok_res.status_code == 200
            data = ok_res.json()
            assert data["raw_path"] == "/Alice%20Smith%2B1/%E2%9C%93"
            assert data["raw_query"] == "tag=a&tag=b&order=1"

            # 5. Unlisted method returns 405, unknown route returns 404 (0 upstream calls)
            adm_tok, _ = create_access_token(
                "admin-1", "adm", "admin", ttl_seconds=60, secret=os.environ["JWT_SECRET"]
            )
            up_before = len(fake_upstream.received_requests)
            r405 = c.patch("/api/orders", headers={"Authorization": f"Bearer {adm_tok}"})
            r404 = c.get("/api/nonexistent", headers={"Authorization": f"Bearer {adm_tok}"})
            assert r405.status_code == 405
            assert r404.status_code == 404
            assert len(fake_upstream.received_requests) == up_before
