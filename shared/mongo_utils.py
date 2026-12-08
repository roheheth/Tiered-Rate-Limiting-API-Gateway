import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")

_logger = logging.getLogger("startup")


async def retry_mongo_startup(
    operation: Callable[[], Awaitable[T]],
    *,
    service_name: str,
    max_attempts: int = 5,
    base_delay_sec: float = 0.5,
) -> T:
    """Retry transient MongoDB connection errors during container boot."""
    last_exc: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return await operation()
        except Exception as exc:
            last_exc = exc
            if attempt >= max_attempts:
                break
            delay = min(5.0, base_delay_sec * (2 ** (attempt - 1)))
            _logger.warning(
                "%s MongoDB startup check attempt %d/%d failed (%s); retrying in %.1fs",
                service_name,
                attempt,
                max_attempts,
                type(exc).__name__,
                delay,
            )
            await asyncio.sleep(delay)
    if last_exc is None:
        raise RuntimeError(f"{service_name} failed startup")
    raise last_exc


async def check_mongo_ready(client: object) -> bool:
    """Ping MongoDB cleanly without exposing URIs or hostnames."""
    try:
        await client.admin.command("ping")  # type: ignore[attr-defined]
        return True
    except Exception:
        return False
