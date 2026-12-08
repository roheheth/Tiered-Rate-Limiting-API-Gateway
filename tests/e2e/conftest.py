"""Compose E2E fixtures: HTTP client targeting GATEWAY_URL with clean auto-skip when offline."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _resolve_gateway_url() -> str:
    url = os.getenv("GATEWAY_URL", "").strip()
    if url:
        return url.rstrip("/")
    env_file = PROJECT_ROOT / ".env"
    port = "5050"
    if env_file.exists():
        vals = dotenv_values(env_file)
        port = str(vals.get("PORT") or port)
    return f"http://127.0.0.1:{port}"


@pytest.fixture(scope="session")
def gateway_url() -> str:
    return _resolve_gateway_url()


@pytest.fixture
def e2e_client(gateway_url: str):
    try:
        r = httpx.get(f"{gateway_url}/health", timeout=2.0)
        if r.status_code >= 500:
            pytest.skip(f"Gateway unhealthy at {gateway_url} ({r.status_code})")
    except Exception as exc:
        pytest.skip(f"Gateway unreachable at {gateway_url} ({type(exc).__name__})")

    with httpx.Client(base_url=gateway_url, timeout=10.0) as client:
        yield client
