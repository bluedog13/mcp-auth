"""OAuth metadata fix middleware.

This module provides middleware to fix OAuth metadata URL in WWW-Authenticate header.

References:
- RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage
    https://datatracker.ietf.org/doc/html/rfc6750#section-3
- RFC 9728: OAuth 2.0 Protected Resource Metadata
    https://datatracker.ietf.org/doc/html/rfc9728/#name-www-authenticate-response
"""

import os
from collections.abc import Awaitable, Callable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class OAuthMetadataFixMiddleware(BaseHTTPMiddleware):
    """Middleware to fix OAuth metadata URL in WWW-Authenticate header."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Process the request and fix OAuth metadata URL in WWW-Authenticate header.

        Modifies the response's WWW-Authenticate header to:
        1. Fix OAuth metadata URLs by removing /mcp from the path
        2. Add scope parameter with configured scopes (including offline_access)
        """
        response = await call_next(request)

        # Fix the OAuth metadata URL in WWW-Authenticate header
        if "www-authenticate" in response.headers:
            auth_header = response.headers["www-authenticate"]

            # Fix the OAuth metadata URL by removing /mcp suffix from the path
            if "resource_metadata=" in auth_header:
                # Handle both patterns: /mcp/.well-known and /.well-known/.../mcp
                if "/mcp/.well-known" in auth_header:
                    auth_header = auth_header.replace(
                        "/mcp/.well-known", "/.well-known"
                    )
                elif "oauth-protected-resource/mcp" in auth_header:
                    auth_header = auth_header.replace(
                        "oauth-protected-resource/mcp", "oauth-protected-resource"
                    )

            # Add scope parameter if configured (space-separated per RFC 6750 Section 3)
            scopes = os.environ.get("SCOPES", "")
            if "scope=" not in auth_header:
                # Normalize scopes to space-separated format per RFC 6750
                scope_list = [s for s in scopes.replace(",", " ").split() if s]
                # Always include offline_access scope
                if "offline_access" not in scope_list:
                    scope_list.append("offline_access")
                space_separated_scopes = " ".join(scope_list)
                auth_header = f'{auth_header}, scope="{space_separated_scopes}"'

            response.headers["www-authenticate"] = auth_header

        return response
