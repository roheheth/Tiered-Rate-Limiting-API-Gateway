# Load Test & Latency Overhead Baseline (`load/`)

> **Environment caveat:** Measurements below were recorded on a single-host Windows 10 Docker Desktop VM (`8` logical CPUs, `7.8 GiB` RAM, Python `3.11.18`, Uvicorn `0.55.0`, Locust `2.48.0`, **`1` Uvicorn worker per container**, Redis `8.8` AOF enabled, MongoDB `6.0`, bcrypt cost factor `12`, baseline commit `fde8c75`, `2026-12-08 15:55 UTC`). Windows/Docker Desktop VM NAT numbers are indicative only and include container bridge latency absent on bare-metal Linux.

## Direct Upstream vs. Gateway Overhead (`make bench`)

| Workload | Requests / Concurrency | Direct Upstream (`p50` / `p95` / `p99` / RPS) | Through Gateway (`p50` / `p95` / `p99` / RPS) | Measured Gateway Overhead |
|---|---|---|---|---|
| Public route (`GET /api/users` vs `user-service:5051`) — IP Lua + forwarding | `150` @ `10` | `45.39` / `153.25` / `169.21 ms` / `176.67` RPS | `89.58` / `153.61` / `204.38 ms` / `102.46` RPS | **`+44.19 ms` p50**, **`+0.36 ms` p95** |
| Protected route (`GET /api/orders` vs `order-service:5053`) — IP Lua + JWT + Redis revocation `MGET` + User Lua + forwarding | `100` @ `10` (`25` isolated users) | `25.64` / `80.35` / `92.69 ms` / `283.70` RPS | `108.09` / `191.22` / `233.74 ms` / `80.61` RPS | **`+82.45 ms` p50**, **`+110.87 ms` p95** |

## Locust Headless Scenarios (`load/locustfile.py`)

| Scenario | Users / Spawn / Duration | Total Reqs | Failure % | Throughput (RPS) | Steady API `p50` | Steady API `p95` | Steady API `p99` | Outcome |
|---|---|---|---|---|---|---|---|---|
| `steady_state` (`docker-compose.load.yml`) | `15` VUs, `3/s`, `20s` | `224` | `0.00%` (`0` HTTP 429, `0` 5xx) | `14.28` req/s | `21–25 ms` | `81.0 ms` | `99.0 ms` | **PASS** (exit `0`) |
| `steady_state` (`LOCUST_MAX_P95_MS=1.0` threshold gate check) | `3` VUs, `3/s`, `10s` | `20` | `0.00%` | `3.55` req/s | `110 ms` | `586.7 ms` (breached `1.0 ms`) | `586.7 ms` | **FAIL** (exit `1`, expected) |
| `rate_limit` (8-call `/api/orders` burst/VU) | `3` VUs, `3/s`, `10s` | `69` (`63` probes) | `0.00%` (valid `429` + `Retry-After`, `0` 5xx) | `11.63` req/s | `19 ms` | `42.0 ms` | `310.0 ms` | **PASS** (exit `0`) |
| `auth_burst` (concurrent bcrypt logins + `/health/live` probes) | `8` VUs, `4/s`, `12s` | `32` | `0.00%` (`/health/live` `22 ms` p95 < `150 ms`) | `5.49` req/s | `420 ms` (login) / `22 ms` (`/health/live`) | `539.6 ms` | `539.6 ms` | **PASS** (exit `0`) |

## Headroom & How to Reproduce

```powershell
docker compose -f docker-compose.yml -f docker-compose.load.yml up -d --wait
make bench        # Direct upstream vs gateway latency delta JSON
make load-smoke   # Headless steady-state SLA gate (CSV/HTML in logs/)
```

Default steady-state thresholds in [`locustfile.py`](./locustfile.py) (`LOCUST_MAX_P95_MS=400.0`, `LOCUST_MAX_P99_MS=850.0`, `LOCUST_MAX_ERROR_RATIO=0.01`, `LOCUST_MIN_RPS=5.0`, `LOCUST_HEALTH_MAX_P95_MS=150.0`) include headroom for single-worker container VM variance. Tighten them on dedicated Linux runners via environment variables.
