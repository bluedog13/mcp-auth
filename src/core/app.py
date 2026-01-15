"""Main application factory and entry point.

This module provides the main application factory for the DCR Demo MCP Server,
including health check endpoints, middleware configuration, and server startup.
"""

# pylint: disable=W1203

import contextlib
import logging
import os
import uuid
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from src.core.mcp_server import mcp
from src.middleware import OAuthMetadataFixMiddleware
from src.settings import get_config, setup_env

logger = logging.getLogger(__name__)

INSTANCE_ID = str(uuid.uuid4())[:8]
VERSION = "1.0.0"


async def oauth_protected_resource(_request: Request) -> JSONResponse:
    """Return OAuth protected resource metadata for DCR clients."""
    scopes = [
        scope.strip()
        for scope in os.environ.get("SCOPES", "").split(",")
        if scope.strip()
    ]
    if "offline_access" not in scopes:
        scopes.append("offline_access")

    resource_server_url = os.environ.get("RESOURCE_SERVER_URL", "")
    discovery_url = os.environ.get("OIDC_DISCOVERY_URL", "")
    authorization_server = discovery_url
    # Strip well-known paths to get the base authorization server URL
    for suffix in ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]:
        authorization_server = authorization_server.replace(suffix, "")

    return JSONResponse(
        {
            "resource": resource_server_url,
            "authorization_servers": [authorization_server],
            "scopes_supported": scopes,
            "bearer_methods_supported": ["header"],
            # "client_id": client_id,
        }
    )


@contextlib.asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[None]:
    """Application lifespan context manager."""
    async with contextlib.AsyncExitStack() as stack:
        await stack.enter_async_context(mcp.session_manager.run())
        logger.info("Lifespan: Started MCP session manager")
        yield


def create_application() -> Starlette:
    """Create and configure the Starlette application."""
    logger.info("Creating DCR Demo MCP Server application")

    setup_env()

    app_routes = [
        Route(
            "/.well-known/oauth-protected-resource",
            oauth_protected_resource,
            methods=["GET"],
        )
    ]

    mcp_asgi_app = mcp.streamable_http_app()

    app = Starlette(
        routes=app_routes + [Mount("/", app=mcp_asgi_app)],
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(OAuthMetadataFixMiddleware)

    logger.info("Application created successfully")
    return app


def main() -> None:
    """Application entry point."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    try:
        config: dict[str, Any] = get_config()
        app = create_application()

        logger.info(
            f"Starting DCR Demo MCP Server on {config['host']}:{config['port']}"
        )

        uvicorn.run(
            app,
            host=str(config["host"]),
            port=int(config["port"]),
            log_level=str(config["log_level"]).lower(),
        )

    except KeyboardInterrupt:
        logger.info("Server stopped by user")
    except Exception as e:
        logger.error(f"Server error: {e}")
        raise


if __name__ == "__main__":
    main()
