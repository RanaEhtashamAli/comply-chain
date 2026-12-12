"""API key middleware for ComplyChain REST API."""

import os
import secrets
from typing import Any, Callable, Optional

_API_KEY_HEADER = "X-ComplyChain-API-Key"


def keys_match(provided: Optional[str], required: str) -> bool:
    """Compare an offered API key against the configured one in constant time.

    A plain `provided != required` returns as soon as it reaches a differing
    byte, so the time it takes reveals how much of the key the caller already
    has. That turns key recovery into a byte-at-a-time search instead of a
    brute force over the whole key.

    Both values are encoded before comparison: compare_digest raises
    TypeError on a str containing non-ASCII, and a header is attacker
    controlled, so comparing the bytes keeps a hostile value on the same
    "wrong key" path as any other instead of surfacing a 500.
    """
    if provided is None:
        return False
    return secrets.compare_digest(provided.encode("utf-8"), required.encode("utf-8"))


try:
    from fastapi import Request
    from fastapi.responses import JSONResponse
    from starlette.middleware.base import BaseHTTPMiddleware

    class APIKeyMiddleware(BaseHTTPMiddleware):
        """Enforces X-ComplyChain-API-Key header when COMPLYCHAIN_API_KEY env var is set.

        With the variable unset there is no authentication at all. create_app
        logs a warning in that case; this middleware stays permissive so local
        development and the test suite keep working.
        """

        async def dispatch(self, request: Request, call_next: Callable) -> Any:
            required_key = os.environ.get("COMPLYCHAIN_API_KEY")
            if required_key:
                provided = request.headers.get(_API_KEY_HEADER)
                if not keys_match(provided, required_key):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "detail": f"Missing or invalid {_API_KEY_HEADER} header."
                        },
                    )
            return await call_next(request)

except ImportError:
    pass
