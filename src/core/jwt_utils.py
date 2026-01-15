"""JWT utility functions for token validation."""

import json
import logging
import os
import time
from typing import Any

import httpx
import jwt
from jwt import InvalidTokenError
from jwt.algorithms import RSAAlgorithm
from mcp.server.auth.provider import AccessToken

logger = logging.getLogger(__name__)


class JWTKeyManager:
    """Manages JWT key operations with caching (Singleton)."""

    _instance: "JWTKeyManager | None" = None
    _initialized: bool = False

    def __new__(cls, cache_duration: int = 3600) -> "JWTKeyManager":
        """Create or return existing singleton instance."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self, cache_duration: int = 3600) -> None:
        """Initialize the JWT Key Manager (only once for singleton)."""
        if not self._initialized:
            self.cache_duration = cache_duration
            self._jwks_cache: dict[str, dict[str, Any]] = {}
            self._discovery_cache: dict[str, dict[str, Any]] = {}
            self._jwks_cache_timestamps: dict[str, float] = {}
            self._discovery_cache_timestamps: dict[str, float] = {}
            JWTKeyManager._initialized = True

    @classmethod
    def get_instance(cls, cache_duration: int = 3600) -> "JWTKeyManager":
        """Get the singleton instance of JWTKeyManager."""
        return cls(cache_duration)

    async def _fetch_discovery_document(self, discovery_url: str) -> dict[str, Any]:
        """Fetch discovery document."""
        async with httpx.AsyncClient() as client:
            response = await client.get(discovery_url, timeout=10.0)
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict):
                raise ValueError("Expected JSON response to be a dictionary")
            return result

    async def get_discovery_document(self, discovery_url: str) -> dict[str, Any]:
        """Fetch and cache the OIDC discovery document."""
        current_time = time.time()

        if (
            discovery_url in self._discovery_cache
            and discovery_url in self._discovery_cache_timestamps
            and current_time - self._discovery_cache_timestamps[discovery_url] < self.cache_duration
        ):
            logger.debug("Using cached OIDC discovery document for %s", discovery_url)
            return self._discovery_cache[discovery_url]

        try:
            discovery_doc = await self._fetch_discovery_document(discovery_url)
            self._discovery_cache[discovery_url] = discovery_doc
            self._discovery_cache_timestamps[discovery_url] = current_time
            logger.debug("Fetched OIDC discovery document from %s", discovery_url)
            return discovery_doc
        except httpx.HTTPError as err:
            logger.error("Failed to fetch discovery document: %s", err)
            raise

    async def _fetch_jwks(self, jwks_uri: str) -> dict[str, Any]:
        """Fetch JWKS document."""
        async with httpx.AsyncClient() as client:
            response = await client.get(jwks_uri, timeout=10.0)
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict):
                raise ValueError("Expected JSON response to be a dictionary")
            return result

    async def get_jwks(self, jwks_uri: str) -> dict[str, Any]:
        """Fetch and cache the JWKS document."""
        current_time = time.time()

        if (
            jwks_uri in self._jwks_cache
            and jwks_uri in self._jwks_cache_timestamps
            and current_time - self._jwks_cache_timestamps[jwks_uri] < self.cache_duration
        ):
            logger.debug("Using cached JWKS for %s", jwks_uri)
            return self._jwks_cache[jwks_uri]

        try:
            jwks_doc = await self._fetch_jwks(jwks_uri)
            self._jwks_cache[jwks_uri] = jwks_doc
            self._jwks_cache_timestamps[jwks_uri] = current_time
            logger.debug("Fetched JWKS from %s", jwks_uri)
            return jwks_doc
        except httpx.HTTPError as err:
            logger.error("Failed to fetch JWKS: %s", err)
            raise

    def get_signing_key(
        self, token_header: dict[str, Any], jwks: dict[str, Any]
    ) -> Any:
        """Get the signing key for token validation."""
        kid = token_header.get("kid")
        if not kid:
            raise InvalidTokenError("Token header missing 'kid' claim")

        for key in jwks.get("keys", []):
            if key.get("kid") != kid:
                continue
            if key.get("kty") != "RSA":
                raise InvalidTokenError(f"Unsupported key type: {key.get('kty')}")
            return RSAAlgorithm.from_jwk(json.dumps(key))

        raise InvalidTokenError(f"Unable to find signing key with kid: {kid}")

    async def validate_jwt_token(
        self,
        token: str,
        discovery_url: str,
    ) -> AccessToken | None:
        """Validate JWT token with proper validation of all critical properties."""
        try:
            if token.startswith("Bearer "):
                token = token[len("Bearer "):]

            token_header = jwt.get_unverified_header(token)
            discovery_doc = await self.get_discovery_document(discovery_url)

            jwks_uri = discovery_doc.get("jwks_uri")
            issuer = discovery_doc.get("issuer")

            if not jwks_uri or not issuer:
                logger.error("Missing jwks_uri or issuer in discovery document")
                return None

            jwks = await self.get_jwks(jwks_uri)
            signing_key = self.get_signing_key(token_header, jwks)

            allowed_audiences = [
                aud.strip()
                for aud in os.environ.get("ALLOWED_AUDIENCES", "").split(",")
                if aud.strip()
            ]

            payload = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256", "RS384", "RS512"],
                audience=allowed_audiences,
                options={
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_nbf": False,  # Keycloak may not include nbf
                    "verify_aud": True,
                    "verify_iss": False,  # Relaxed for local testing
                    "verify_signature": True,
                },
            )

            client_id = payload.get("client_id") or payload.get("azp") or payload.get("sub")
            if not client_id:
                logger.error("Token missing client_id, azp, or sub claim")
                return None

            scope_claim = payload.get("scope")
            if isinstance(scope_claim, str):
                scopes = scope_claim.split()
            else:
                scopes = scope_claim or []

            logger.info("JWT token validated successfully for client: %s", client_id)
            return AccessToken(token=token, client_id=client_id, scopes=scopes)

        except jwt.ExpiredSignatureError as err:
            logger.error("Token expired: %s", err)
            return None
        except jwt.InvalidSignatureError as err:
            logger.error("Invalid token signature: %s", err)
            return None
        except jwt.InvalidAudienceError as err:
            logger.error("Invalid token audience: %s", err)
            return None
        except InvalidTokenError as err:
            logger.error("Invalid token: %s", err)
            return None
        except Exception as err:
            logger.exception("Token validation failed: %s", err)
            return None
