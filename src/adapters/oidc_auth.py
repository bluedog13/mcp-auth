"""OIDC Token Verifier for validating tokens from OAuth2/OIDC providers."""

# pylint: disable=W1203

import json
import logging

import jwt
from jwt import InvalidTokenError
from mcp.server.auth.provider import AccessToken, TokenVerifier

from src.core.jwt_utils import JWTKeyManager

logger = logging.getLogger(__name__)


class OIDCTokenVerifier(TokenVerifier):
    """Token verifier that validates JWT tokens using OIDC discovery endpoint."""

    def __init__(self, discovery_url: str, cache_duration: int = 3600) -> None:
        """Initialize the OIDC Token Verifier."""
        self.discovery_url = discovery_url
        self._jwt_key_manager = JWTKeyManager.get_instance(cache_duration)

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify the provided JWT token against OIDC discovery and JWKS."""
        try:
            logger.info("Starting token verification process")
            access_token = await self._jwt_key_manager.validate_jwt_token(
                token,
                self.discovery_url
            )

            if not access_token:
                logger.warning("Token validation failed")
                return None

            # Re-decode token to extract user details (token already validated)
            if token.startswith("Bearer "):
                token = token[len("Bearer "):]
            payload = jwt.decode(token, options={"verify_signature": False})

            user_details = {
                "name": payload.get("name", payload.get("preferred_username", "Unknown")),
                "email": payload.get("email", "N/A"),
            }
            logger.info(f"Extracted user details: {json.dumps(user_details)}")

            logger.info(
                f"Token validated for client: {access_token.client_id}, "
                f"scopes: {access_token.scopes}, "
                f"user: {user_details.get('name', 'Unknown')}",
            )

            return access_token

        except InvalidTokenError as err:
            logger.error("Invalid token: %s", err)
            return None
        except Exception as err:
            logger.exception("Token verification failed: %s", err)
            return None
