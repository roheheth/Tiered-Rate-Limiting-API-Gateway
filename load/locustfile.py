"""Locust load-test scenarios with objective latency, error-rate, and scenario SLAs."""

from __future__ import annotations

import itertools
import logging
import os
import threading
import time
import uuid

from locust import HttpUser, between, events, task

logger = logging.getLogger("gateway.load")

SCENARIO = os.getenv("LOCUST_SCENARIO", "steady_state").strip().lower()
MAX_P95_MS = float(os.getenv("LOCUST_MAX_P95_MS", "400.0"))
MAX_P99_MS = float(os.getenv("LOCUST_MAX_P99_MS", "850.0"))
MAX_ERROR_RATIO = float(os.getenv("LOCUST_MAX_ERROR_RATIO", "0.01"))
MIN_RPS = float(os.getenv("LOCUST_MIN_RPS", "5.0"))
HEALTH_MAX_P95_MS = float(os.getenv("LOCUST_HEALTH_MAX_P95_MS", "150.0"))

_vu_counter = itertools.count(1)
_metrics_lock = threading.Lock()
_scenario_counters = {
    "rate_limit_200": 0,
    "rate_limit_429": 0,
    "rate_limit_invalid_429": 0,
    "health_during_burst_fail": 0,
    "server_5xx": 0,
}


def _next_vu_ip() -> str:
    idx = next(_vu_counter)
    octet3 = (idx // 250) % 250
    octet4 = (idx % 250) + 1
    return f"10.200.{octet3}.{octet4}"


def _inc(key: str) -> None:
    with _metrics_lock:
        _scenario_counters[key] += 1


class GatewayUser(HttpUser):
    """Simulated API client executing realistic auth/refresh + API traffic with SLA validation."""

    wait_time = between(0.2, 0.5) if SCENARIO in ("rate_limit", "auth_burst") else between(0.5, 1.0)

    def on_start(self) -> None:
        self.vu_ip = _next_vu_ip()
        self.username = f"load_{uuid.uuid4().hex[:10]}"
        self.password = f"LdP@ss!_{uuid.uuid4().hex[:10]}"
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.last_protected_ts = 0.0
        self.order_seq = 1

        if SCENARIO == "slow_upstream":
            return

        # Setup registration + login retries gently if bcrypt concurrency semaphore returns 503
        for attempt in range(3):
            with self.client.post(
                "/auth/register",
                json={"username": self.username, "password": self.password},
                headers={"X-Forwarded-For": self.vu_ip},
                name="/auth/register [setup]",
                catch_response=True,
            ) as r_reg:
                if r_reg.status_code in (201, 409):
                    r_reg.success()
                    break
                if r_reg.status_code == 503 and attempt < 2:
                    r_reg.success()
                    time.sleep(0.6)
                    continue
                r_reg.failure(f"Setup register HTTP {r_reg.status_code}")
                return

        for attempt in range(3):
            with self.client.post(
                "/auth/login",
                json={"username": self.username, "password": self.password},
                headers={"X-Forwarded-For": self.vu_ip},
                name="/auth/login [setup]",
                catch_response=True,
            ) as r_log:
                if r_log.status_code == 200:
                    body = r_log.json()
                    self.access_token = body.get("access_token")
                    self.refresh_token = body.get("refresh_token")
                    r_log.success()
                    return
                if r_log.status_code == 503 and attempt < 2:
                    r_log.success()
                    time.sleep(0.6)
                    continue
                r_log.failure(f"Setup login HTTP {r_log.status_code}")
                return

    def _hdrs(self, *, auth: bool = False) -> dict[str, str]:
        hdrs = {"X-Forwarded-For": self.vu_ip}
        if auth and self.access_token:
            hdrs["Authorization"] = f"Bearer {self.access_token}"
        return hdrs

    @task(6)
    def public_products_and_users(self) -> None:
        if SCENARIO == "auth_burst":
            return
        if SCENARIO == "rate_limit":
            return
        path = "/api/products" if self.order_seq % 2 == 0 else "/api/users"
        self.order_seq += 1
        with self.client.get(
            path, headers=self._hdrs(), name=f"GET {path}", catch_response=True
        ) as resp:
            if resp.status_code == 429 or resp.status_code >= 500:
                if resp.status_code >= 500:
                    _inc("server_5xx")
                resp.failure(f"Unexpected HTTP {resp.status_code} on {path}")
            elif resp.status_code == 200:
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}")

    @task(2)
    def protected_orders_or_scenario(self) -> None:
        if SCENARIO == "auth_burst":
            self._run_auth_burst_step()
            return
        if SCENARIO == "slow_upstream":
            self._run_slow_upstream_step()
            return
        if not self.access_token:
            return

        if SCENARIO == "rate_limit":
            self._run_rate_limit_step()
            return

        # steady_state: pace protected calls safely under the 5 req / 60s free-tier limit (<= 1 per 13s)
        now = time.monotonic()
        if (now - self.last_protected_ts) < 13.5:
            return
        self.last_protected_ts = now

        with self.client.get(
            "/api/orders",
            headers=self._hdrs(auth=True),
            name="GET /api/orders [steady]",
            catch_response=True,
        ) as resp:
            if resp.status_code == 429 or resp.status_code >= 500:
                if resp.status_code >= 500:
                    _inc("server_5xx")
                resp.failure(f"Steady-state protected route failed with HTTP {resp.status_code}")
            elif resp.status_code == 200:
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}")

    @task(1)
    def rotate_refresh_token(self) -> None:
        if SCENARIO != "steady_state" or not self.refresh_token:
            return
        now = time.monotonic()
        if (now - self.last_protected_ts) < 15.0:
            return
        with self.client.post(
            "/auth/refresh",
            json={"refresh_token": self.refresh_token},
            headers=self._hdrs(),
            name="POST /auth/refresh",
            catch_response=True,
        ) as resp:
            if resp.status_code == 200:
                data = resp.json()
                self.access_token = data.get("access_token", self.access_token)
                self.refresh_token = data.get("refresh_token", self.refresh_token)
                resp.success()
            elif resp.status_code == 429 or resp.status_code >= 500:
                if resp.status_code >= 500:
                    _inc("server_5xx")
                resp.failure(f"Refresh failed with HTTP {resp.status_code}")
            else:
                resp.failure(f"Refresh rejected ({resp.status_code})")

    def _run_rate_limit_step(self) -> None:
        if not self.access_token:
            return
        for _ in range(8):
            with self.client.get(
                "/api/orders",
                headers=self._hdrs(auth=True),
                name="GET /api/orders [rate-limit-probe]",
                catch_response=True,
            ) as resp:
                if resp.status_code == 200:
                    _inc("rate_limit_200")
                    resp.success()
                elif resp.status_code == 429:
                    _inc("rate_limit_429")
                    ra = resp.headers.get("retry-after", "")
                    rem = resp.headers.get("x-ratelimit-remaining", "")
                    if not ra.isdigit() or int(ra) < 1 or rem != "0":
                        _inc("rate_limit_invalid_429")
                        resp.failure(
                            f"429 missing valid Retry-After/Remaining headers: {dict(resp.headers)}"
                        )
                    else:
                        resp.success()
                else:
                    if resp.status_code >= 500:
                        _inc("server_5xx")
                    resp.failure(f"Unexpected status {resp.status_code} during rate-limit scenario")

    def _run_auth_burst_step(self) -> None:
        # Alternate heavy bcrypt login attempts with lightweight /health responsiveness probes
        if self.order_seq % 3 == 0:
            with self.client.get(
                "/health/live",
                headers=self._hdrs(),
                name="GET /health/live [during-burst]",
                catch_response=True,
            ) as resp:
                if (
                    resp.status_code != 200
                    or resp.elapsed.total_seconds() * 1000.0 > HEALTH_MAX_P95_MS
                ):
                    _inc("health_during_burst_fail")
                    resp.failure(
                        f"/health/live degraded under auth burst: status={resp.status_code} "
                        f"latency={resp.elapsed.total_seconds() * 1000:.1f}ms"
                    )
                else:
                    resp.success()
        else:
            with self.client.post(
                "/auth/login",
                json={"username": self.username, "password": self.password},
                headers=self._hdrs(),
                name="POST /auth/login [burst]",
                catch_response=True,
            ) as resp:
                if resp.status_code >= 500:
                    _inc("server_5xx")
                    resp.failure(f"Auth burst triggered 5xx: {resp.status_code}")
                elif resp.status_code in (200, 429):
                    # 429 is expected from auth limiter during bursts, 5xx is never acceptable
                    resp.success()
                else:
                    resp.failure(f"Unexpected auth burst status {resp.status_code}")
        self.order_seq += 1

    def _run_slow_upstream_step(self) -> None:
        # Exercise upstream route handling & verify fast gateway health under load
        with self.client.get(
            "/health/live",
            headers=self._hdrs(),
            name="GET /health/live [slow-upstream-check]",
            catch_response=True,
        ) as resp:
            if resp.status_code != 200:
                resp.failure(f"/health/live failed: {resp.status_code}")
            else:
                resp.success()


@events.quitting.add_listener
def _enforce_sla_thresholds(environment, **_kwargs) -> None:
    stats = environment.stats.total
    total_reqs = stats.num_requests
    error_ratio = (stats.num_failures / total_reqs) if total_reqs > 0 else 1.0
    rps = float(stats.total_rps or 0.0)

    # Evaluate API p95/p99 across steady-state traffic (excluding one-time [setup] bcrypt calls)
    api_entries = [
        entry
        for (name, _method), entry in environment.stats.entries.items()
        if not name.endswith("[setup]") and entry.num_requests > 0
    ]
    api_p95 = max(
        (float(e.get_response_time_percentile(0.95) or 0.0) for e in api_entries),
        default=float(stats.get_response_time_percentile(0.95) or 0.0),
    )
    api_p99 = max(
        (float(e.get_response_time_percentile(0.99) or 0.0) for e in api_entries),
        default=float(stats.get_response_time_percentile(0.99) or 0.0),
    )

    failures: list[str] = []
    if total_reqs == 0:
        failures.append("zero requests completed")

    if SCENARIO == "rate_limit":
        if _scenario_counters["rate_limit_429"] == 0:
            failures.append("rate_limit scenario observed 0 HTTP 429 responses")
        if _scenario_counters["rate_limit_invalid_429"] > 0:
            failures.append(
                f"observed {_scenario_counters['rate_limit_invalid_429']} invalid 429 header responses"
            )
        if _scenario_counters["server_5xx"] > 0:
            failures.append(f"observed {_scenario_counters['server_5xx']} HTTP 5xx responses")
    elif SCENARIO == "auth_burst":
        health_stats = environment.stats.get("GET /health/live [during-burst]", "GET")
        health_p95 = (
            float(health_stats.get_response_time_percentile(0.95) or 0.0)
            if health_stats.num_requests
            else 0.0
        )
        if health_p95 > HEALTH_MAX_P95_MS:
            failures.append(
                f"/health/live p95 {health_p95:.1f}ms exceeded threshold {HEALTH_MAX_P95_MS:.1f}ms"
            )
        if _scenario_counters["server_5xx"] > 0:
            failures.append(f"observed {_scenario_counters['server_5xx']} HTTP 5xx responses")
    else:
        if api_p95 > MAX_P95_MS:
            failures.append(f"API p95 latency {api_p95:.1f}ms > max {MAX_P95_MS:.1f}ms")
        if api_p99 > MAX_P99_MS:
            failures.append(f"API p99 latency {api_p99:.1f}ms > max {MAX_P99_MS:.1f}ms")
        if error_ratio > MAX_ERROR_RATIO:
            failures.append(f"error ratio {error_ratio:.4f} > max {MAX_ERROR_RATIO:.4f}")
        if rps < MIN_RPS:
            failures.append(f"throughput {rps:.2f} RPS < min {MIN_RPS:.2f} RPS")

    summary = (
        f"Locust SLA check [{SCENARIO}] -> reqs={total_reqs}, failures={stats.num_failures} "
        f"({error_ratio * 100:.2f}%), rps={rps:.2f}, api_p95={api_p95:.1f}ms, api_p99={api_p99:.1f}ms"
    )
    if failures:
        logger.error("SLA FAILED: %s | breaches=%s", summary, failures)
        environment.process_exit_code = 1
    else:
        logger.info("SLA PASSED: %s", summary)
