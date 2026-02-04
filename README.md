# MCP Auth Demo

A demo setup for testing OAuth 2.0 authentication flows with MCP servers, featuring both **Dynamic Client Registration (DCR)** and **Client ID Metadata Document (CIMD)** protocols.

## Components

- **MCP Server** - FastMCP-based server with OIDC authentication (Python)
- **DCR Auth Server** - OAuth 2.0 server with Dynamic Client Registration support (Node.js)
- **CIMD Auth Server** - OAuth 2.0 server implementing Client ID Metadata Document protocol (Node.js)

## Documentation

- [OAuth Flow Quick Reference](docs/flows.md) - Step-by-step flow diagrams for DCR and CIMD

## Project Structure

```_
mcp_auth/
├── README.md
├── pyproject.toml
├── .env
├── src/                        # MCP Server (Python)
│   ├── main.py
│   ├── settings.py
│   ├── core/
│   │   ├── app.py              # Starlette app factory
│   │   ├── mcp_server.py       # FastMCP server with tools
│   │   └── jwt_utils.py        # JWT validation utilities
│   ├── adapters/
│   │   └── oidc_auth.py        # OIDC token verifier
│   └── middleware/
│       └── oauth_middleware.py
├── dcr_auth_server/            # DCR OAuth Server (Node.js)
│   ├── index.js                # Express app and endpoints
│   ├── helpers.js              # JWT, PKCE, and auth helpers
│   └── package.json
├── cimd_auth_server/           # CIMD OAuth Server (Node.js)
│   ├── index.js                # Express app and endpoints
│   ├── helpers.js              # JWT, PKCE, CIMD validation helpers
│   └── package.json
└── docs/
    └── flows.md                # OAuth flow quick reference
```

## Quick Start

### 1. Install dependencies

```bash
# Python MCP server
python -m venv .venv
source .venv/bin/activate
pip install -e .

# Node.js OAuth servers
cd cimd_auth_server && npm install && cd ..
cd dcr_auth_server && npm install && cd ..
```

### 2. Start the OAuth servers

```bash
# Terminal 1 - CIMD server (port 3000)
cd cimd_auth_server && npm start

# Terminal 2 - DCR server (port 3001)
cd dcr_auth_server && npm start
```

### 3. Start the MCP server

```bash
# Terminal 3 - MCP server (port 8000)
source .venv/bin/activate
python -m src.main
```

## Endpoints

### CIMD OAuth Server (port 3000)

| Endpoint | URL |
|----------|-----|
| OAuth Discovery | http://localhost:3000/.well-known/oauth-authorization-server |
| Authorize | http://localhost:3000/authorize |
| Token | http://localhost:3000/token |

### DCR OAuth Server (port 3001)

| Endpoint | URL |
|----------|-----|
| OAuth Discovery | http://localhost:3001/.well-known/oauth-authorization-server |
| DCR Registration | http://localhost:3001/register |
| Authorize | http://localhost:3001/authorize |
| Token | http://localhost:3001/token |

### MCP Server (port 8000)

| Endpoint | URL |
|----------|-----|
| MCP Endpoint | http://localhost:8000/mcp |
| OAuth Protected Resource | http://localhost:8000/.well-known/oauth-protected-resource |

## Available MCP Tools

| Tool | Description |
|------|-------------|
| `echo(message)` | Echo back a message |
| `get_weather(city)` | Get current weather for a city |
| `get_posts(user_id?)` | Get posts from JSONPlaceholder API |

## Configuration

Create a `.env` file with:

```env
OIDC_DISCOVERY_URL=http://localhost:3001/.well-known/oauth-authorization-server
RESOURCE_SERVER_URL=http://localhost:8000/mcp
SCOPES=mcp:tools
ALLOWED_HOSTS=localhost:8000
```

## OAuth Flow Diagram

```_
┌─────────┐       ┌─────────────┐      ┌──────────────┐
│  Client │       │  MCP Server │      │  Auth Server │
└────┬────┘       └──────┬──────┘      └──────┬───────┘
     │                   │                    │
     │ POST /mcp (no auth)                    │
     ├──────────────────>│                    │
     │                   │                    │
     │ 401 + resource_metadata               │
     │<──────────────────┤                    │
     │                   │                    │
     │ GET /.well-known/oauth-authorization-server
     ├───────────────────────────────────────>│
     │                   │                    │
     │ OAuth Config (+ DCR endpoint if DCR)   │
     │<───────────────────────────────────────┤
     │                   │                    │
     │ Authorization flow (PKCE)              │
     ├───────────────────────────────────────>│
     │                   │                    │
     │ Access Token                           │
     │<───────────────────────────────────────┤
     │                   │                    │
     │ POST /mcp (with Bearer token)          │
     ├──────────────────>│                    │
     │                   │                    │
     │ MCP Response      │                    │
     │<──────────────────┤                    │
```

## VS Code MCP Configuration

Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "demo-mcp-local": {
      "url": "http://localhost:8000/mcp",
      "type": "http"
    }
  }
}
```
