import asyncio
import random

import httpx
from config.circuit_breaker import CircuitBreaker


class GatewayProxyError(Exception):
    """Base error hierarchy for proxy forwarding and resilience failures."""


class PayloadTooLargeError(GatewayProxyError):
    pass


class MalformedFramingError(GatewayProxyError):
    pass


class UpgradeUnsupportedError(GatewayProxyError):
    pass


class CircuitOpenError(GatewayProxyError):
    def __init__(self, retry_after: int):
        super().__init__(f"Upstream circuit open (retry_after={retry_after}s)")
        self.retry_after = retry_after


class BulkheadFullError(GatewayProxyError):
    def __init__(self, retry_after: int = 1):
        super().__init__("Upstream bulkhead capacity exhausted")
        self.retry_after = retry_after


class TotalDeadlineExceededError(GatewayProxyError):
    pass


class ResponseTooLargeError(GatewayProxyError):
    pass


class ClientDisconnectedError(GatewayProxyError):
    pass


def map_upstream_error(
    exc: Exception, request_id: str | None = None
) -> tuple[int, dict, dict[str, str]]:
    """
    Single centralized error-mapping table for all proxy/upstream failures.
    Returns (status_code, json_body, extra_headers). Never leaks hostnames or exception text.
    """
    headers: dict[str, str] = {}

    if isinstance(exc, PayloadTooLargeError):
        status_code, detail = 413, "Payload Too Large"
    elif isinstance(exc, MalformedFramingError):
        status_code, detail = 400, "Bad Request"
    elif isinstance(exc, UpgradeUnsupportedError):
        status_code, detail = 426, "Protocol upgrade not supported"
        headers["Connection"] = "close"
    elif isinstance(exc, (CircuitOpenError, BulkheadFullError)):
        status_code, detail = 503, "Service Unavailable"
        headers["Retry-After"] = str(max(1, exc.retry_after))
    elif isinstance(exc, httpx.PoolTimeout):
        status_code, detail = 503, "Service Unavailable"
        headers["Retry-After"] = "1"
    elif isinstance(exc, httpx.ConnectError):
        status_code, detail = 503, "Service Unavailable"
        headers["Retry-After"] = "5"
    elif isinstance(
        exc,
        (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout, TotalDeadlineExceededError),
    ):
        status_code, detail = 504, "Gateway Timeout"
    elif isinstance(
        exc,
        (
            httpx.RemoteProtocolError,
            httpx.ReadError,
            httpx.WriteError,
            httpx.ProtocolError,
            ResponseTooLargeError,
        ),
    ):
        status_code, detail = 502, "Bad Gateway"
    else:
        status_code, detail = 502, "Bad Gateway"

    body = {"detail": detail}
    if request_id:
        body["request_id"] = request_id
    return status_code, body, headers


class UpstreamResilienceState:
    """Per-upstream circuit breaker, bulkhead semaphore, retry budget, and metrics."""

    def __init__(self, name: str, cfg: dict):
        self.name = name
        self.update_config(cfg)

        breaker_cfg = cfg["breaker"]
        self.breaker = CircuitBreaker(
            name=f"upstream:{name}",
            failure_threshold=int(breaker_cfg["failure_threshold"]),
            failure_window_sec=float(breaker_cfg["failure_window_sec"]),
            cooldown_sec=float(breaker_cfg["cooldown_sec"]),
        )
        self.semaphore = asyncio.Semaphore(self.max_concurrency)
        self.in_flight = 0
        self.total_requests = 0
        self.retry_count = 0
        self.retry_budget_exhausted = 0
        self.error_count = 0

        # Token-bucket retry budget: refills by retry_budget_ratio per original request
        self._retry_tokens = float(self.retry_budget_burst)

    def update_config(self, cfg: dict) -> None:
        self.max_concurrency = max(1, int(cfg["max_concurrency"]))
        self.queue_timeout_sec = float(cfg["queue_timeout_sec"])
        retries_cfg = cfg["retries"]
        self.retry_budget_ratio = float(retries_cfg["retry_budget_ratio"])
        self.retry_budget_burst = float(retries_cfg["retry_budget_burst"])
        self.retry_budget_cap = max(self.retry_budget_burst, 20.0)

    def record_new_request(self) -> None:
        self.total_requests += 1
        self._retry_tokens = min(
            self.retry_budget_cap, self._retry_tokens + self.retry_budget_ratio
        )

    def try_consume_retry_budget(self) -> bool:
        if self._retry_tokens >= 1.0:
            self._retry_tokens -= 1.0
            self.retry_count += 1
            return True
        self.retry_budget_exhausted += 1
        return False

    def metrics(self) -> dict:
        return {
            **self.breaker.summary(),
            "in_flight": self.in_flight,
            "max_concurrency": self.max_concurrency,
            "total_requests": self.total_requests,
            "retry_count": self.retry_count,
            "retry_budget_exhausted": self.retry_budget_exhausted,
            "error_count": self.error_count,
        }


class UpstreamRegistry:
    """Registry holding resilience state per logical upstream name."""

    def __init__(self):
        self._states: dict[str, UpstreamResilienceState] = {}

    def get(self, name: str, cfg: dict) -> UpstreamResilienceState:
        state = self._states.get(name)
        if state is None:
            state = UpstreamResilienceState(name, cfg)
            self._states[name] = state
        return state

    def reset_all(self) -> None:
        self._states.clear()

    def all_metrics(self) -> dict[str, dict]:
        return {name: st.metrics() for name, st in self._states.items()}


upstream_registry = UpstreamRegistry()


def full_jitter_backoff(attempt_idx: int, base_sec: float, max_sec: float) -> float:
    cap = min(max_sec, base_sec * (2 ** max(0, attempt_idx - 1)))
    return random.uniform(0.0, cap)
