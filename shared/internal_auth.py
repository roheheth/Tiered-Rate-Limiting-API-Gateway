import hmac

from fastapi import HTTPException, Request, status

from shared.security_config import get_internal_auth_secret

INTERNAL_AUTH_SECRET = get_internal_auth_secret()


async def require_internal_auth(request: Request) -> None:
    """
    Defense-in-depth check on downstream services: verify constant-time X-Internal-Auth
    header injected by the API Gateway.
    """
    provided = request.headers.get("x-internal-auth")
    if not provided or not hmac.compare_digest(
        provided.encode("utf-8"), INTERNAL_AUTH_SECRET.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: invalid internal authentication",
        )
