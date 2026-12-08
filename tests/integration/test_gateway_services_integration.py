"""In-process integration tests wiring real gateway + downstream apps to real Redis DB 15 + MongoDB."""

from __future__ import annotations

import asyncio
import datetime
import secrets
import uuid

import bcrypt
import pytest

pytestmark = pytest.mark.integration


def _ip_hdr(ip: str, token: str | None = None) -> dict[str, str]:
    hdrs = {"X-Forwarded-For": ip}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


async def _register_and_login(client, ip: str, username: str, password: str) -> dict[str, str]:
    r_reg = await client.post(
        "/auth/register",
        json={"username": username, "password": password},
        headers=_ip_hdr(ip),
    )
    assert r_reg.status_code == 201, r_reg.text
    user_id = r_reg.json()["id"]

    r_log = await client.post(
        "/auth/login",
        json={"username": username, "password": password},
        headers=_ip_hdr(ip),
    )
    assert r_log.status_code == 200, r_log.text
    data = r_log.json()
    return {
        "id": user_id,
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
    }


async def test_auth_refresh_rotation_reuse_revocation_and_logout(
    integrated_gateway, unique_ip, unique_user
):
    c = integrated_gateway["client"]
    uname, pwd = unique_user
    session = await _register_and_login(c, unique_ip, uname, pwd)

    # Access protected route succeeds
    r_ord = await c.get("/api/orders", headers=_ip_hdr(unique_ip, session["access_token"]))
    assert r_ord.status_code == 200

    # Refresh token rotates cleanly (old refresh token cannot be reused)
    r_ref1 = await c.post(
        "/auth/refresh",
        json={"refresh_token": session["refresh_token"]},
        headers=_ip_hdr(unique_ip),
    )
    assert r_ref1.status_code == 200
    new_access = r_ref1.json()["access_token"]
    new_refresh = r_ref1.json()["refresh_token"]
    assert new_refresh != session["refresh_token"]

    # Reusing already-rotated refresh token triggers family revocation -> both old and new invalid!
    r_reuse = await c.post(
        "/auth/refresh",
        json={"refresh_token": session["refresh_token"]},
        headers=_ip_hdr(unique_ip),
    )
    assert r_reuse.status_code == 401

    r_after_rev = await c.post(
        "/auth/refresh",
        json={"refresh_token": new_refresh},
        headers=_ip_hdr(unique_ip),
    )
    assert r_after_rev.status_code == 401

    # Logout denylists active access JTI immediately in Redis
    r_out = await c.post("/auth/logout", headers=_ip_hdr(unique_ip, new_access))
    assert r_out.status_code == 200

    r_denied = await c.get("/api/orders", headers=_ip_hdr(unique_ip, new_access))
    assert r_denied.status_code == 401


async def test_registration_race_normalization_and_admin_role_promotion(
    integrated_gateway, unique_user
):
    c = integrated_gateway["client"]
    mongo_db = integrated_gateway["mongo_db"]
    uname, pwd = unique_user

    # Registering with client-supplied 'role' is rejected cleanly (422, extra='forbid')
    r_forbid_role = await c.post(
        "/auth/register",
        json={"username": f"evil_{uuid.uuid4().hex[:6]}", "password": pwd, "role": "admin"},
        headers=_ip_hdr("100.65.0.250"),
    )
    assert r_forbid_role.status_code == 422

    # Unknown username and wrong password return identical status, WWW-Authenticate, and body
    r_unknown = await c.post(
        "/auth/login",
        json={"username": f"no_such_{uuid.uuid4().hex[:8]}", "password": pwd},
        headers=_ip_hdr("100.65.0.251"),
    )
    r_wrong_pw = await c.post(
        "/auth/login",
        json={"username": uname, "password": "WrongPassword!987"},
        headers=_ip_hdr("100.65.0.252"),
    )
    assert r_unknown.status_code == 401
    assert r_wrong_pw.status_code == 401
    assert r_unknown.json() == r_wrong_pw.json()
    assert r_unknown.headers.get("www-authenticate") == r_wrong_pw.headers.get("www-authenticate")

    # Case-insensitive & invisible-normalization race condition: 20 concurrent requests, only 1 succeeds
    ips = [f"100.65.0.{i + 1}" for i in range(20)]
    results = await asyncio.gather(
        *[
            c.post(
                "/auth/register",
                json={"username": uname if i % 2 == 0 else uname.upper(), "password": pwd},
                headers=_ip_hdr(ips[i]),
            )
            for i in range(20)
        ]
    )
    statuses = [r.status_code for r in results]
    assert statuses.count(201) == 1
    assert statuses.count(409) == 19

    # Register user + admin (seed admin role directly in ephemeral gw_test_* DB)
    r_u = await c.post(
        "/auth/register",
        json={"username": f"promo_{uuid.uuid4().hex[:6]}", "password": pwd},
        headers=_ip_hdr("100.65.1.1"),
    )
    assert r_u.status_code == 201
    target_id = r_u.json()["id"]

    adm_name = f"adm_{uuid.uuid4().hex[:6]}"
    adm_reg = await c.post(
        "/auth/register",
        json={"username": adm_name, "password": pwd},
        headers=_ip_hdr("100.65.1.2"),
    )
    assert adm_reg.status_code == 201
    await mongo_db["users"].update_one({"username": adm_name}, {"$set": {"role": "admin"}})
    adm_log = await c.post(
        "/auth/login",
        json={"username": adm_name, "password": pwd},
        headers=_ip_hdr("100.65.1.2"),
    )
    adm_tok = adm_log.json()["access_token"]

    # Login target as free first (to verify old token invalidation + non-admin 403)
    old_log = await c.post(
        "/auth/login",
        json={"username": r_u.json()["username"], "password": pwd},
        headers=_ip_hdr("100.65.1.3"),
    )
    old_tok = old_log.json()["access_token"]

    # Non-admin cannot promote a user -> 403
    r_non_adm = await c.patch(
        f"/auth/users/{target_id}/role",
        json={"role": "premium"},
        headers=_ip_hdr("100.65.1.3", old_tok),
    )
    assert r_non_adm.status_code == 403

    # Admin promotes target to premium -> old token invalidated immediately
    r_patch = await c.patch(
        f"/auth/users/{target_id}/role",
        json={"role": "premium"},
        headers=_ip_hdr("100.65.1.2", adm_tok),
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["role"] == "premium"

    r_old_after = await c.get("/api/orders", headers=_ip_hdr("100.65.1.3", old_tok))
    assert r_old_after.status_code == 401

    # Fresh login receives premium limit=20
    new_log = await c.post(
        "/auth/login",
        json={"username": r_u.json()["username"], "password": pwd},
        headers=_ip_hdr("100.65.1.4"),
    )
    prem_tok = new_log.json()["access_token"]
    r_prem = await c.get("/api/orders", headers=_ip_hdr("100.65.1.4", prem_tok))
    assert r_prem.status_code == 200
    assert r_prem.headers["x-ratelimit-limit"] == "20"


async def test_order_ownership_idor_and_legacy_password_upgrade(
    integrated_gateway, unique_ip, unique_user
):
    c = integrated_gateway["client"]
    mongo_db = integrated_gateway["mongo_db"]
    uname_a, pwd_a = unique_user
    uname_b = f"usrb_{uuid.uuid4().hex[:8]}"
    pwd_b = f"Str0ngPass!_{uuid.uuid4().hex[:8]}"

    user_a = await _register_and_login(c, unique_ip, uname_a, pwd_a)
    user_b = await _register_and_login(c, "100.65.2.10", uname_b, pwd_b)

    # User A creates an order
    order_num = 90001
    r_create = await c.post(
        "/api/orders",
        json={"order_id": order_num, "item": "Mechanical Keyboard"},
        headers=_ip_hdr(unique_ip, user_a["access_token"]),
    )
    assert r_create.status_code == 200

    # Seeded legacy ownerless orders (101, 102) are hidden from non-admin users (never leaked or deleted)
    r_list_a = await c.get("/api/orders", headers=_ip_hdr(unique_ip, user_a["access_token"]))
    assert r_list_a.status_code == 200
    assert r_list_a.json()["orders"] == [order_num]
    assert (
        await c.get("/api/orders/101", headers=_ip_hdr("100.65.2.10", user_b["access_token"]))
    ).status_code == 404

    # User B receives 404 (not 403/200) trying to view/modify User A's order
    assert (
        await c.get(
            f"/api/orders/{order_num}", headers=_ip_hdr("100.65.2.10", user_b["access_token"])
        )
    ).status_code == 404
    assert (
        await c.put(
            f"/api/orders/{order_num}",
            json={"item": "hijacked"},
            headers=_ip_hdr("100.65.2.10", user_b["access_token"]),
        )
    ).status_code == 404

    # Seed a legacy hash_version=1 bcrypt account directly in Mongo -> login upgrades hash_version to 2
    legacy_name = f"leg_{uuid.uuid4().hex[:8]}"
    legacy_pwd = f"LegacyPass!_{secrets.token_hex(4)}"
    legacy_hash = bcrypt.hashpw(legacy_pwd.encode("utf-8"), bcrypt.gensalt(rounds=4)).decode(
        "utf-8"
    )
    await mongo_db["users"].insert_one(
        {
            "username": legacy_name,
            "username_normalized": legacy_name.lower(),
            "password": legacy_hash,
            "hash_version": 1,
            "role": "free",
            "tokens_valid_after": 0.0,
            "created_at": datetime.datetime.now(datetime.UTC),
        }
    )
    r_leg = await c.post(
        "/auth/login",
        json={"username": legacy_name, "password": legacy_pwd},
        headers=_ip_hdr("100.65.2.11"),
    )
    assert r_leg.status_code == 200
    upgraded_doc = await mongo_db["users"].find_one({"username": legacy_name})
    assert upgraded_doc is not None
    assert upgraded_doc["hash_version"] == 2
