"""Measure direct upstream latency vs gateway proxy + rate-limiter + JWT/revocation overhead."""

from __future__ import annotations

import asyncio
import datetime
import json
import math
import os
import platform
import secrets
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent.parent


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def _total_ram_gb() -> float:
    try:
        if os.name == "nt":
            import ctypes

            class _MemStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStatus()
            stat.dwLength = ctypes.sizeof(_MemStatus)
            windll = getattr(ctypes, "windll", None)
            if windll is not None:
                windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                return round(float(stat.ullTotalPhys) / (1024**3), 1)
            return 0.0
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return round(kb / (1024**2), 1)
    except (OSError, ValueError):
        return 0.0
    return 0.0


def _git_sha() -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        return "unknown"
    try:
        return (
            subprocess.check_output(  # noqa: S603
                [git_bin, "rev-parse", "--short", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL
            )
            .decode("utf-8")
            .strip()
        )
    except Exception:
        return "unknown"


async def _measure_target(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    total_requests: int,
    concurrency: int,
    warmup: int = 10,
) -> dict[str, Any]:
    for _ in range(warmup):
        r = await client.get(url, headers=headers)
        r.raise_for_status()

    sem = asyncio.Semaphore(concurrency)
    latencies_ms: list[float] = []
    statuses: dict[int, int] = {}

    async def _one() -> None:
        async with sem:
            t0 = time.perf_counter()
            resp = await client.get(url, headers=headers)
            dt = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt)
            statuses[resp.status_code] = statuses.get(resp.status_code, 0) + 1

    wall_start = time.perf_counter()
    await asyncio.gather(*[_one() for _ in range(total_requests)])
    wall_sec = max(1e-6, time.perf_counter() - wall_start)

    latencies_ms.sort()
    return {
        "requests": total_requests,
        "concurrency": concurrency,
        "rps": round(total_requests / wall_sec, 2),
        "p50_ms": round(_percentile(latencies_ms, 50), 2),
        "p95_ms": round(_percentile(latencies_ms, 95), 2),
        "p99_ms": round(_percentile(latencies_ms, 99), 2),
        "statuses": statuses,
    }


async def run_benchmark() -> dict[str, Any]:
    env_vals = dotenv_values(ROOT / ".env") if (ROOT / ".env").exists() else {}
    internal_secret = os.getenv("INTERNAL_AUTH_SECRET") or str(
        env_vals.get("INTERNAL_AUTH_SECRET") or ""
    )
    gw_url = os.getenv("GATEWAY_URL", "http://127.0.0.1:5050").rstrip("/")
    direct_user_url = os.getenv("BENCH_DIRECT_USER_URL", "http://127.0.0.1:5051")
    direct_order_url = os.getenv("BENCH_DIRECT_ORDER_URL", "http://127.0.0.1:5053")

    if not internal_secret:
        raise RuntimeError("INTERNAL_AUTH_SECRET is required for direct upstream calls")

    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. Direct user-service vs public GET /api/users through gateway (1 Redis IP Lua call + proxy)
        direct_pub = await _measure_target(
            client,
            f"{direct_user_url}/",
            headers={"X-Internal-Auth": internal_secret},
            total_requests=150,
            concurrency=10,
        )
        gw_pub = await _measure_target(
            client,
            f"{gw_url}/api/users",
            headers={"X-Forwarded-For": "10.210.1.1"},
            total_requests=150,
            concurrency=10,
        )

        # 2. Register + login ephemeral user for authenticated /api/orders comparison
        uname = f"bench_{uuid.uuid4().hex[:10]}"
        pwd = f"Bnch!_{secrets.token_hex(8)}"
        reg = await client.post(
            f"{gw_url}/auth/register",
            json={"username": uname, "password": pwd},
            headers={"X-Forwarded-For": "10.210.2.1"},
        )
        reg.raise_for_status()
        uid = reg.json()["id"]
        log = await client.post(
            f"{gw_url}/auth/login",
            json={"username": uname, "password": pwd},
            headers={"X-Forwarded-For": "10.210.2.1"},
        )
        log.raise_for_status()
        tok = log.json()["access_token"]

        # Note: use unique XFF IPs / below free-tier limit (5 req) OR premium user?
        # Wait: protected /api/orders free-tier capacity is 5! So measure 5 protected calls per 30 fresh users
        # or hit direct vs gateway for 50 calls across 15 fresh users (each <= 4 calls < 5 limit -> zero 429s)!
        direct_prot = await _measure_target(
            client,
            f"{direct_order_url}/",
            headers={
                "X-Internal-Auth": internal_secret,
                "X-User-Id": uid,
                "X-User-Role": "free",
            },
            total_requests=100,
            concurrency=10,
        )

        # Prepare 25 distinct users so 100 calls (4 per user < 5 limit) trigger zero 429s cleanly
        tokens: list[str] = [tok]
        for idx in range(24):
            u_i = f"bench_{uuid.uuid4().hex[:10]}"
            ip_i = f"10.210.3.{idx + 1}"
            r_u = await client.post(
                f"{gw_url}/auth/register",
                json={"username": u_i, "password": pwd},
                headers={"X-Forwarded-For": ip_i},
            )
            r_u.raise_for_status()
            l_u = await client.post(
                f"{gw_url}/auth/login",
                json={"username": u_i, "password": pwd},
                headers={"X-Forwarded-For": ip_i},
            )
            l_u.raise_for_status()
            tokens.append(l_u.json()["access_token"])

        sem = asyncio.Semaphore(10)
        prot_latencies: list[float] = []
        prot_statuses: dict[int, int] = {}
        call_plan = [
            (tokens[i % len(tokens)], f"10.210.4.{(i % len(tokens)) + 1}") for i in range(100)
        ]

        async def _prot_call(t: str, ip_addr: str) -> None:
            async with sem:
                t0 = time.perf_counter()
                r = await client.get(
                    f"{gw_url}/api/orders",
                    headers={"Authorization": f"Bearer {t}", "X-Forwarded-For": ip_addr},
                )
                prot_latencies.append((time.perf_counter() - t0) * 1000.0)
                prot_statuses[r.status_code] = prot_statuses.get(r.status_code, 0) + 1

        t_prot0 = time.perf_counter()
        await asyncio.gather(*[_prot_call(t, ip_addr) for t, ip_addr in call_plan])
        prot_wall = max(1e-6, time.perf_counter() - t_prot0)
        prot_latencies.sort()
        gw_prot = {
            "requests": 100,
            "concurrency": 10,
            "rps": round(100 / prot_wall, 2),
            "p50_ms": round(_percentile(prot_latencies, 50), 2),
            "p95_ms": round(_percentile(prot_latencies, 95), 2),
            "p99_ms": round(_percentile(prot_latencies, 99), 2),
            "statuses": prot_statuses,
        }

    return {
        "date": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": _git_sha(),
        "environment": {
            "os": f"{platform.system()} {platform.release()}",
            "cpu_count": os.cpu_count(),
            "ram_gb": _total_ram_gb(),
            "python": platform.python_version(),
            "uvicorn_workers": 1,
        },
        "public_proxy_vs_direct": {
            "direct_user_service": direct_pub,
            "gateway_public": gw_pub,
            "overhead_p50_ms": round(gw_pub["p50_ms"] - direct_pub["p50_ms"], 2),
            "overhead_p95_ms": round(gw_pub["p95_ms"] - direct_pub["p95_ms"], 2),
        },
        "protected_proxy_vs_direct": {
            "direct_order_service": direct_prot,
            "gateway_protected_jwt_2x_redis": gw_prot,
            "overhead_p50_ms": round(gw_prot["p50_ms"] - direct_prot["p50_ms"], 2),
            "overhead_p95_ms": round(gw_prot["p95_ms"] - direct_prot["p95_ms"], 2),
        },
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_benchmark()), indent=2))
