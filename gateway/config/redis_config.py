import os

import redis.asyncio as redis
from logger import logger

from shared.log_utils import sanitize_for_log
from shared.security_config import get_redis_url

REDIS_URL = get_redis_url()
REDIS_SOCKET_TIMEOUT_SEC = float(os.getenv("REDIS_SOCKET_TIMEOUT_SEC", "0.5"))
REDIS_CONNECT_TIMEOUT_SEC = float(os.getenv("REDIS_CONNECT_TIMEOUT_SEC", "0.5"))

# Create connection pool & client with short timeouts so a dead Redis never stalls requests
redis_client = redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_timeout=REDIS_SOCKET_TIMEOUT_SEC,
    socket_connect_timeout=REDIS_CONNECT_TIMEOUT_SEC,
)


async def check_redis_connection():
    try:
        await redis_client.ping()
        logger.info("Connected to Redis successfully.")
    except Exception as e:
        logger.error(f"Redis Connection Error: {sanitize_for_log(e)}")
