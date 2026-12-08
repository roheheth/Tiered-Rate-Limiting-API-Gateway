"""Contract and drift tests tying README tables, OpenAPI security, and gateway runtime together."""

from __future__ import annotations

import copy
import os

import httpx
import pytest
from asgi_lifespan import LifespanManager
from config.settings import GatewaySettings
from routes.routes_config import ROUTES_CONFIG, classify_operation_access

from scripts.generate_docs import README_PATH, render_updated_readme

pytestmark = pytest.mark.unit


def test_readme_generated_tables_match_config():
    current = README_PATH.read_text(encoding="utf-8")
    expected = render_updated_readme(current)
    assert current.replace("\r\n", "\n") == expected.replace("\r\n", "\n"), (
        "README.md endpoint or rate-limit tables drifted from ROUTES_CONFIG / settings. "
        "Run `uv run python scripts/generate_docs.py --write`."
    )


async def test_route_policy_and_openapi_security_contract(gateway_factory, fake_upstream):
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        docs_enabled=True,
        ip_rate_limit_capacity=500,
        auth_rate_limit_capacity=500,
    )
    app = gateway_factory(settings=cfg)
    schema = app.openapi()

    # Deterministic & cached identity
    assert app.openapi() is schema
    # No top-level global security requirement
    assert "security" not in schema
    assert "bearerAuth" in schema["components"]["securitySchemes"]

    # Built-in health and root routes are explicitly public (security: [])
    for builtin in ("/", "/health", "/health/live", "/health/ready"):
        assert builtin in schema["paths"]
        assert schema["paths"][builtin]["get"]["security"] == []

    # OpenAPI must never disclose internal upstream service hostnames or ports
    serialized = str(schema)
    for forbidden_host in ("5051", "5052", "5053", "5054", "mongodb", "redis:6379"):
        assert forbidden_host not in serialized

    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        # Walk every configured route + method in ROUTES_CONFIG
        for prefix, route_cfg in ROUTES_CONFIG.items():
            for method, method_policy in route_cfg["methods"].items():
                info = classify_operation_access(route_cfg, method_policy)
                op = schema["paths"][prefix][method.lower()]

                # Every operation has explicit security matching policy
                expected_sec = [{"bearerAuth": []}] if info["auth_scheme"] == "bearer" else []
                assert op["security"] == expected_sec, (
                    f"{method} {prefix} OpenAPI security mismatch"
                )
                assert op.get("x-upstream") == route_cfg["upstream"]
                if info["roles"]:
                    assert op.get("x-required-roles") == info["roles"]
                    assert "Requires role(s):" in op["description"]

                # Unauthenticated gateway behavior matches protected_at_gateway
                before_hits = len(fake_upstream.received_requests)
                res = await c.request(method, prefix)
                if info["protected_at_gateway"]:
                    assert res.status_code == 401, f"Protected {method} {prefix} did not return 401"
                    assert len(fake_upstream.received_requests) == before_hits
                else:
                    assert res.status_code not in (401, 403), (
                        f"Public {method} {prefix} unexpectedly blocked at gateway ({res.status_code})"
                    )
                    assert len(fake_upstream.received_requests) == before_hits + 1

        # Default-deny: unauthenticated unlisted path returns 401 (anti-enumeration), authenticated returns 404/405
        up_before = len(fake_upstream.received_requests)
        assert (await c.get("/unlisted/endpoint")).status_code == 401
        from shared.jwt_utils import create_access_token

        adm_tok, _ = create_access_token(
            "contract-admin", "adm", "admin", ttl_seconds=60, secret=os.environ["JWT_SECRET"]
        )
        adm_hdr = {"Authorization": f"Bearer {adm_tok}"}
        assert (await c.get("/unlisted/endpoint", headers=adm_hdr)).status_code == 404
        assert (await c.patch("/api/orders", headers=adm_hdr)).status_code == 405
        assert len(fake_upstream.received_requests) == up_before


def test_dynamic_route_added_to_config_updates_openapi_without_code_change(gateway_factory):
    custom_routes = copy.deepcopy(ROUTES_CONFIG)
    custom_routes["/api/reports"] = {
        "upstream": "order-service",
        "target": "http://order-service:5053",
        "rate_limit_profile": "general",
        "exact": True,
        "methods": {
            "GET": {"protected": False},
            "POST": {"protected": True, "roles": ["admin"]},
        },
    }
    cfg = GatewaySettings(
        jwt_secret=os.environ["JWT_SECRET"],
        internal_auth_secret=os.environ["INTERNAL_AUTH_SECRET"],
        docs_enabled=True,
    )
    app = gateway_factory(settings=cfg, routes_override=custom_routes)
    schema = app.openapi()

    assert schema["paths"]["/api/reports"]["get"]["security"] == []
    assert schema["paths"]["/api/reports"]["post"]["security"] == [{"bearerAuth": []}]
    assert schema["paths"]["/api/reports"]["post"]["x-required-roles"] == ["admin"]


async def test_docs_remain_disabled_by_default_in_prod_settings(gateway_factory):
    from shared.jwt_utils import create_access_token

    app = gateway_factory()
    tok, _ = create_access_token(
        "docs-check-u", "u", "admin", ttl_seconds=60, secret=os.environ["JWT_SECRET"]
    )
    async with (
        LifespanManager(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/docs")).status_code == 401
        assert (await c.get("/docs", headers={"Authorization": f"Bearer {tok}"})).status_code == 404
        assert (
            await c.get("/openapi.json", headers={"Authorization": f"Bearer {tok}"})
        ).status_code == 404
