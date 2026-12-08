import datetime
import math
import time

from logger import logger

from shared.log_utils import sanitize_for_log


class CircuitBreaker:
    """Dependency-free circuit breaker (closed -> open -> half_open single probe)."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        failure_window_sec: float = 30.0,
        cooldown_sec: float = 15.0,
        log_interval_sec: float = 5.0,
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.failure_window_sec = failure_window_sec
        self.cooldown_sec = cooldown_sec
        self.log_interval_sec = log_interval_sec
        self.reset()

    def reset(self) -> None:
        self.state = "closed"
        self._failure_timestamps: list[float] = []
        self._opened_at: float | None = None
        self._probe_in_flight: bool = False
        self._last_error_time: str | None = None
        self._last_error_message: str | None = None
        self._last_log_mono: float = 0.0

    def allow_request(self) -> tuple[bool, bool]:
        """Returns (can_proceed, is_probe)."""
        if self.state == "closed":
            return True, False

        if self.state == "open":
            if self._opened_at is None:
                return True, False
            if (time.monotonic() - self._opened_at) < self.cooldown_sec:
                return False, False
            self.state = "half_open"
            self._probe_in_flight = True
            logger.warning(f"Circuit breaker '{self.name}' transitioning to HALF-OPEN for probe")
            return True, True

        if self._probe_in_flight:
            return False, False
        self._probe_in_flight = True
        return True, True

    def record_success(self) -> None:
        if self.state != "closed":
            logger.info(f"Circuit breaker '{self.name}' recovered: {self.state.upper()} -> CLOSED")
        self.state = "closed"
        self._failure_timestamps.clear()
        self._opened_at = None
        self._probe_in_flight = False

    def record_failure(self, error: Exception | str) -> None:
        now_mono = time.monotonic()
        self._last_error_time = (
            datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        )
        self._last_error_message = sanitize_for_log(error)

        if self.state == "half_open":
            self.state = "open"
            self._opened_at = now_mono
            self._probe_in_flight = False
            logger.error(
                f"Circuit breaker '{self.name}' probe failed; re-OPENED for {self.cooldown_sec}s: "
                f"{self._last_error_message}"
            )
            return

        cutoff = now_mono - self.failure_window_sec
        self._failure_timestamps = [t for t in self._failure_timestamps if t >= cutoff]
        self._failure_timestamps.append(now_mono)

        if len(self._failure_timestamps) >= self.failure_threshold:
            self.state = "open"
            self._opened_at = now_mono
            logger.error(
                f"Circuit breaker '{self.name}' OPENED after {len(self._failure_timestamps)} failures "
                f"within {self.failure_window_sec}s (cooldown {self.cooldown_sec}s)"
            )

    def retry_after_seconds(self) -> int:
        if self.state == "open" and self._opened_at is not None:
            remaining = self.cooldown_sec - (time.monotonic() - self._opened_at)
            return max(1, math.ceil(remaining))
        return max(1, math.ceil(self.cooldown_sec))

    def should_log_throttled(self) -> bool:
        now_mono = time.monotonic()
        if (now_mono - self._last_log_mono) >= self.log_interval_sec:
            self._last_log_mono = now_mono
            return True
        return False

    def summary(self) -> dict:
        return {
            "circuit_state": self.state,
            "consecutive_failures": len(self._failure_timestamps),
            "failure_threshold": self.failure_threshold,
            "last_error_time": self._last_error_time,
        }
