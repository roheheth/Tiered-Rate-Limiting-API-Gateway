# Load Testing (`load/`)

Locust benchmarks are isolated from unit/integration tests and installed in the separate `load` dependency group (`uv run --group load ...`).

## Scenarios (`LOCUST_SCENARIO`)

1. **`steady_state` (default)**: Realistic mix of public catalog (`GET /api/products`, `GET /api/users`), rate-paced protected reads (`GET /api/orders`, strictly < 5 req/60s per VU), and `POST /auth/refresh` rotation. **All HTTP 429 and 5xx responses fail the request**, and headless runs enforce:
   - `LOCUST_MAX_P95_MS` (default `400.0`)
   - `LOCUST_MAX_P99_MS` (default `850.0`)
   - `LOCUST_MAX_ERROR_RATIO` (default `0.01`)
   - `LOCUST_MIN_RPS` (default `5.0`)
2. **`rate_limit`**: Bursts `GET /api/orders` past the 5 req/min free-tier quota and asserts HTTP 429s occur with `Retry-After >= 1` and `X-RateLimit-Remaining: 0`, with zero 5xx errors.
3. **`auth_burst`**: Concurrently stresses bcrypt `/auth/login` while asserting `/health/live` p95 remains <= `LOCUST_HEALTH_MAX_P95_MS` (`150.0` ms) with zero 5xx errors.
4. **`slow_upstream`**: Verifies gateway liveness/health responsiveness cleanly.

## Running Headless with Reports & Threshold Gate

```powershell
docker compose -f docker-compose.yml -f docker-compose.load.yml up -d

uv run --group load locust -f load/locustfile.py `
  --host http://127.0.0.1:5050 `
  --headless -u 15 -r 5 -t 20s `
  --csv logs/locust-steady --html logs/locust-steady.html
```

Exit code is non-zero (`1`) whenever any configured SLA threshold is breached. See [`BASELINE.md`](./BASELINE.md) for measured hardware baseline numbers.
