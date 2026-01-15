# DCR OAuth Authorization Server

A **minimal OAuth 2.0 authorization server** that implements **Dynamic Client Registration (DCR)** per RFC 7591. This server is designed for:

- **Testing MCP authentication flows** with dynamic client registration
- **Demonstrating DCR** for clients that register at runtime
- Serving as a **reference implementation** for experimentation and learning

---

## Features

- **Dynamic Client Registration (RFC 7591)**
  - Clients register dynamically via `/register` endpoint
  - Returns `client_id` for use in OAuth flows
  - No client secrets (public clients only)

- **JWT Access Tokens**
  - Issues signed JWT access tokens using RS256
  - Generates ephemeral RSA key pair at startup
  - Exposes public key via JWKS endpoint for token verification

- **OAuth 2.0 Endpoints**
  - `/.well-known/oauth-authorization-server` - Authorization server metadata with DCR endpoint
  - `/.well-known/jwks.json` - JSON Web Key Set for token verification
  - `/register` - Dynamic Client Registration endpoint
  - `/authorize` - Authorization endpoint with login form
  - `/token` - Token endpoint for code exchange

- **CORS Support**
  - Permissive CORS headers for browser-based testing

---

## Requirements

- **Node.js** v18 or newer
- **npm**

---

## Installation

```bash
npm install
```

Dependencies:

- `express` - HTTP server framework
- `jsonwebtoken` - JWT signing

---

## Running the Server

```bash
npm start
```

The server listens on `http://localhost:3001` by default.

Override the port:

```bash
PORT=4000 npm start
```

---

## Endpoints

### Authorization Server Metadata

**GET** `/.well-known/oauth-authorization-server`

Returns:

```json
{
  "issuer": "http://localhost:3001",
  "authorization_endpoint": "http://localhost:3001/authorize",
  "token_endpoint": "http://localhost:3001/token",
  "registration_endpoint": "http://localhost:3001/register",
  "jwks_uri": "http://localhost:3001/.well-known/jwks.json",
  "token_endpoint_auth_methods_supported": ["none"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"]
}
```

### JWKS Endpoint

**GET** `/.well-known/jwks.json`

Returns the public key for verifying JWT access tokens:

```json
{
  "keys": [{
    "kty": "RSA",
    "n": "...",
    "e": "AQAB",
    "kid": "...",
    "use": "sig",
    "alg": "RS256"
  }]
}
```

### Dynamic Client Registration

**POST** `/register`

Content-Type: `application/json`

Request body:
```json
{
  "redirect_uris": ["http://127.0.0.1:8080/callback"],
  "client_name": "My MCP Client",
  "grant_types": ["authorization_code"],
  "response_types": ["code"]
}
```

Response (201 Created):
```json
{
  "client_id": "dcr_a1b2c3d4e5f6...",
  "client_id_issued_at": 1234567890,
  "redirect_uris": ["http://127.0.0.1:8080/callback"],
  "client_name": "My MCP Client",
  "response_types": ["code"],
  "grant_types": ["authorization_code"],
  "token_endpoint_auth_method": "none"
}
```

**Required fields:**

- `redirect_uris` - Array of valid redirect URIs

**Optional fields:**

- `client_name` - Human-readable client name (default: "DCR Client")
- `grant_types` - Array of grant types (default: `["authorization_code"]`)
- `response_types` - Array of response types (default: `["code"]`)

### Authorization Endpoint

**GET/POST** `/authorize`

Parameters:

- `client_id` (required) - Client ID from registration
- `redirect_uri` (required) - Must match one registered
- `response_type` (required) - Only `code` is supported
- `state` (optional) - Echoed back in redirect
- `scope` (optional) - Requested scopes

Flow:

1. Validates `client_id` is registered
2. Validates `redirect_uri` against registered URIs
3. Shows login form (demo credentials: `admin` / `admin`)
4. On successful login, redirects with authorization code

### Token Endpoint

**POST** `/token`

Content-Type: `application/x-www-form-urlencoded`

Parameters:

- `grant_type` (required) - Only `authorization_code` supported
- `code` (required) - Authorization code from `/authorize`

Returns:

```json
{
  "access_token": "<signed-jwt>",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

The access token is a signed JWT containing:

- `iss` - Issuer URL
- `sub` - Subject (username)
- `aud` - Audience
- `client_id` - Registered client ID
- `scope` - Granted scopes
- `exp`, `iat` - Expiration and issued-at timestamps

---

## DCR Flow

```_
┌─────────┐                              ┌──────────────┐
│  Client │                              │  DCR Server  │
└────┬────┘                              └──────┬───────┘
     │                                          │
     │ GET /.well-known/oauth-authorization-server
     ├─────────────────────────────────────────>│
     │                                          │
     │ { registration_endpoint: "/register" }   │
     │<─────────────────────────────────────────┤
     │                                          │
     │ POST /register                           │
     │ { redirect_uris: [...] }                 │
     ├─────────────────────────────────────────>│
     │                                          │
     │ { client_id: "dcr_..." }                 │
     │<─────────────────────────────────────────┤
     │                                          │
     │ GET /authorize?client_id=dcr_...         │
     ├─────────────────────────────────────────>│
     │                                          │
     │ [Login form → user authenticates]        │
     │                                          │
     │ Redirect with ?code=...                  │
     │<─────────────────────────────────────────┤
     │                                          │
     │ POST /token { code: ... }                │
     ├─────────────────────────────────────────>│
     │                                          │
     │ { access_token: "<jwt>" }                │
     │<─────────────────────────────────────────┤
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3001` | Server port |
| `ISSUER` | `http://localhost:PORT` | OAuth issuer URL |
| `TOKEN_AUDIENCE` | `http://localhost:8000/mcp` | JWT audience claim |

---

## Testing with MCP

This server is designed to work with MCP servers that require OAuth authentication:

1. Start this DCR server: `npm start`
2. Configure your MCP server to use this as the OAuth provider
3. The MCP client will:
   - Discover endpoints via `/.well-known/oauth-authorization-server`
   - Register dynamically via `/register`
   - Complete the OAuth flow to get an access token
4. The MCP server can verify tokens using the JWKS endpoint

---

## Example: Manual Registration

```bash
# Register a new client
curl -X POST http://localhost:3001/register \
  -H "Content-Type: application/json" \
  -d '{
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "client_name": "Test Client"
  }'

# Response:
# {
#   "client_id": "dcr_abc123...",
#   "client_id_issued_at": 1234567890,
#   ...
# }
```

---

## Differences from CIMD Server

| Feature | DCR Server | CIMD Server |
|---------|-----------|-------------|
| Client Registration | Dynamic via `/register` | Client hosts metadata at URL |
| Client ID | Server-generated (`dcr_...`) | URL to metadata document |
| Discovery | `registration_endpoint` in metadata | `client_id_metadata_document_supported` flag |
| Port | 3001 | 3000 |
