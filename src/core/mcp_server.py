"""MCP Server initialization and configuration.

This module provides the main MCP server implementation for DCR demo,
including tool definitions, authentication setup, and resource handlers.
"""

# pylint: disable=W1203

import logging
import os
from typing import Any

import httpx
import jwt
from mcp import ErrorData
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import McpError
from pydantic import AnyHttpUrl

from src.adapters.oidc_auth import OIDCTokenVerifier

logger = logging.getLogger(__name__)

SERVER_INSTRUCTIONS = (
    "This is a demo MCP server for testing Dynamic Client Registration (DCR) flows. "
    "It provides simple tools to verify authentication is working correctly."
)

# Initialize OIDC token verifier
discovery_url = os.environ.get("OIDC_DISCOVERY_URL", "")
assert discovery_url, "OIDC_DISCOVERY_URL environment variable must be set"

issuer_url = discovery_url.replace("/.well-known/openid-configuration", "")

scopes = [
    scope.strip()
    for scope in os.environ.get("SCOPES", "").split(",")
    if scope.strip()
]

allowed_hosts = [
    host.strip()
    for host in os.environ.get("ALLOWED_HOSTS", "").split(",")
    if host.strip()
]

logger.info(f"Configured OAuth scopes: {scopes}")
logger.info(f"Configured transport allowed hosts: {allowed_hosts}")
logger.info(f"Starting MCP Server with OIDC discovery URL: {discovery_url}")

# MCP Server
server_url = os.environ.get("RESOURCE_SERVER_URL", "")
mcp = FastMCP(
    "DCR Demo MCP Server",
    instructions=SERVER_INSTRUCTIONS,
    stateless_http=True,
    json_response=True,
    token_verifier=OIDCTokenVerifier(discovery_url=discovery_url),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(issuer_url),
        resource_server_url=AnyHttpUrl(server_url),
        required_scopes=scopes,
    ),
    transport_security=TransportSecuritySettings(
        allowed_hosts=allowed_hosts
    ),
)


def _get_user_from_context(ctx: Context) -> dict[str, Any]:
    """Extract user information from the request context."""
    try:
        auth_header = ""
        if ctx.request_context and ctx.request_context.request:
            auth_header = ctx.request_context.request.headers.get("authorization", "")

        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            payload = jwt.decode(token, options={"verify_signature": False})
            return {
                "name": payload.get("name", payload.get("preferred_username", "Unknown")),
                "email": payload.get("email", "N/A"),
                "sub": payload.get("sub", "N/A"),
                "client_id": payload.get("azp", payload.get("client_id", "N/A")),
                "scope": payload.get("scope", "N/A"),
            }
    except Exception as e:
        logger.warning(f"Failed to extract user from context: {e}")

    return {"name": "Unknown", "email": "N/A"}


# Demo Tools

@mcp.tool()
async def echo(ctx: Context, message: str) -> dict[str, Any]:
    """Echo back the input message.

    :param message: The message to echo back
    :param ctx: MCP context object
    :return: dictionary containing the echoed message
    """
    try:
        logger.info(f"MCP tool called: echo (message: {message})")
        user = _get_user_from_context(ctx)

        return {
            "ok": True,
            "message": message,
            "echoed_by": "DCR Demo MCP Server",
            "authenticated_user": user.get("name", "Unknown"),
        }

    except Exception as e:
        logger.exception(f"Error in echo: {e}")
        raise McpError(
            ErrorData(
                code=-32002,
                message=f"Echo operation failed: {str(e)}",
                data=str(e),
            )
        ) from e


@mcp.tool()
async def get_weather(ctx: Context, city: str) -> dict[str, Any]:
    """Get current weather for a city using Open-Meteo API.

    :param city: Name of the city (e.g., "San Francisco", "London", "Tokyo")
    :param ctx: MCP context object
    :return: dictionary containing current weather data
    """
    try:
        logger.info(f"MCP tool called: get_weather (city: {city})")
        user = _get_user_from_context(ctx)

        async with httpx.AsyncClient() as client:
            # First, geocode the city name to get coordinates
            geocode_url = f"https://geocoding-api.open-meteo.com/v1/search?name={city}&count=1"
            geo_response = await client.get(geocode_url, timeout=10.0)
            geo_response.raise_for_status()
            geo_data = geo_response.json()

            if not geo_data.get("results"):
                return {
                    "ok": False,
                    "error": f"City '{city}' not found",
                    "requested_by": user.get("name", "Unknown"),
                }

            location = geo_data["results"][0]
            latitude = location["latitude"]
            longitude = location["longitude"]
            city_name = location.get("name", city)
            country = location.get("country", "")

            # Now get the weather for those coordinates
            weather_url = (
                f"https://api.open-meteo.com/v1/forecast"
                f"?latitude={latitude}&longitude={longitude}"
                f"&current=temperature_2m,relative_humidity_2m,wind_speed_10m,weather_code"
                f"&temperature_unit=celsius"
            )
            weather_response = await client.get(weather_url, timeout=10.0)
            weather_response.raise_for_status()
            data = weather_response.json()

        current = data.get("current", {})
        units = data.get("current_units", {})

        return {
            "ok": True,
            "location": {
                "city": city_name,
                "country": country,
                "latitude": latitude,
                "longitude": longitude,
            },
            "current_weather": {
                "temperature": f"{current.get('temperature_2m')} {units.get('temperature_2m', '°C')}",
                "humidity": f"{current.get('relative_humidity_2m')} {units.get('relative_humidity_2m', '%')}",
                "wind_speed": f"{current.get('wind_speed_10m')} {units.get('wind_speed_10m', 'km/h')}",
                "weather_code": current.get("weather_code"),
            },
            "requested_by": user.get("name", "Unknown"),
        }

    except httpx.HTTPStatusError as e:
        logger.exception(f"HTTP error in get_weather: {e}")
        raise McpError(
            ErrorData(
                code=-32002,
                message=f"Weather API returned error: {e.response.status_code}",
                data=str(e),
            )
        ) from e
    except Exception as e:
        logger.exception(f"Error in get_weather: {e}")
        raise McpError(
            ErrorData(
                code=-32002,
                message=f"Weather operation failed: {str(e)}",
                data=str(e),
            )
        ) from e


@mcp.tool()
async def get_posts(ctx: Context, user_id: int | None = None) -> dict[str, Any]:
    """Get posts from JSONPlaceholder API.

    :param user_id: Optional user ID to filter posts by a specific user (1-10)
    :param ctx: MCP context object
    :return: dictionary containing posts data
    """
    try:
        logger.info(f"MCP tool called: get_posts (user_id: {user_id})")
        user = _get_user_from_context(ctx)

        url = "https://jsonplaceholder.typicode.com/posts"
        if user_id is not None:
            url = f"{url}?userId={user_id}"

        async with httpx.AsyncClient() as client:
            response = await client.get(url, timeout=10.0)
            response.raise_for_status()
            posts = response.json()

        # Limit to first 5 posts for readability
        limited_posts = posts[:5]

        return {
            "ok": True,
            "total_posts": len(posts),
            "showing": len(limited_posts),
            "posts": [
                {
                    "id": post["id"],
                    "user_id": post["userId"],
                    "title": post["title"],
                    "body": post["body"][:100] + "..." if len(post["body"]) > 100 else post["body"],
                }
                for post in limited_posts
            ],
            "requested_by": user.get("name", "Unknown"),
        }

    except httpx.HTTPStatusError as e:
        logger.exception(f"HTTP error in get_posts: {e}")
        raise McpError(
            ErrorData(
                code=-32002,
                message=f"JSONPlaceholder API returned error: {e.response.status_code}",
                data=str(e),
            )
        ) from e
    except Exception as e:
        logger.exception(f"Error in get_posts: {e}")
        raise McpError(
            ErrorData(
                code=-32002,
                message=f"Get posts operation failed: {str(e)}",
                data=str(e),
            )
        ) from e


# MCP Resource Handlers

@mcp.resource("demo://auth")
def get_auth_info() -> str:
    """Get authentication information and requirements."""
    return (
        "\nAuthentication Requirements:\n\n"
        "**OAuth 2.0 with Dynamic Client Registration (DCR)**\n\n"
        "1. Client registers dynamically via DCR endpoint\n"
        "2. Client obtains tokens via Authorization Code + PKCE flow\n"
        "3. Client includes Bearer token in Authorization header\n"
        "4. Server validates JWT using OIDC discovery\n\n"
        f"**OIDC Discovery URL:** {discovery_url}\n"
        f"**Required Scopes:** {', '.join(scopes)}\n"
    )


@mcp.resource("demo://tools")
def get_tools_info() -> str:
    """Get information about available demo tools."""
    return (
        "\nAvailable Demo Tools:\n\n"
        "- echo(message): Echo back a message\n"
        "- whoami(): Get authenticated user information\n"
        "- server_info(): Get server configuration details\n"
        "- get_weather(city): Get current weather for a city by name\n"
        "- get_posts(user_id?): Get posts from JSONPlaceholder API\n"
    )
