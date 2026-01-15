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

- **PKCE Support (RFC 7636)**
  - Proof Key for Code Exchange for public clients
  - Supports `S256` (recommended) and `plain` methods
  - Prevents authorization code interception attacks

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
- `code_challenge` (recommended) - PKCE challenge: `BASE64URL(SHA256(code_verifier))`
- `code_challenge_method` (recommended) - `S256` (recommended) or `plain`

Flow:

1. Validates `client_id` is registered
2. Validates `redirect_uri` against registered URIs
3. Stores `code_challenge` for PKCE validation (if provided)
4. Shows login form (demo credentials: `admin` / `admin`)
5. On successful login, redirects with authorization code

### Token Endpoint

**POST** `/token`

Content-Type: `application/x-www-form-urlencoded`

Parameters:

- `grant_type` (required) - Only `authorization_code` supported
- `code` (required) - Authorization code from `/authorize`
- `code_verifier` (required if PKCE used) - Original random string used to generate challenge
- `client_id` (recommended) - Must match the authorization request
- `redirect_uri` (recommended) - Must match the authorization request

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

## PKCE (Proof Key for Code Exchange)

This server supports PKCE ([RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636)) to prevent authorization code interception attacks.

### How PKCE Works

```
1. Client generates:
   code_verifier  = random string (43-128 chars)
   code_challenge = BASE64URL(SHA256(code_verifier))

2. /authorize receives code_challenge (hash)
   → Server stores it with auth code

3. /token receives code_verifier (original)
   → Server computes SHA256(code_verifier)
   → Compares with stored code_challenge
   → Match = issue token, No match = reject
```

### Generating PKCE Values

**Bash:**
```bash
CODE_VERIFIER=$(openssl rand -base64 32 | tr -d '=/+' | cut -c1-43)
CODE_CHALLENGE=$(echo -n $CODE_VERIFIER | openssl sha256 -binary | base64 | tr -d '=' | tr '/+' '_-')
```

**JavaScript:**
```javascript
const crypto = require('crypto');
const codeVerifier = crypto.randomBytes(32).toString('base64url');
const codeChallenge = crypto.createHash('sha256')
  .update(codeVerifier).digest('base64url');
```

**Python:**
```python
import secrets, hashlib, base64
code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')
code_challenge = base64.urlsafe_b64encode(
    hashlib.sha256(code_verifier.encode()).digest()
).decode().rstrip('=')
```

### Example Flow with PKCE

```bash
# 1. Generate PKCE
CODE_VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CODE_CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

# 2. Authorization request (send challenge)
GET /authorize?
  client_id=dcr_abc123
  &redirect_uri=http://127.0.0.1:8080/callback
  &response_type=code
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256

# 3. Token request (send verifier)
curl -X POST http://localhost:3001/token \
  -d "grant_type=authorization_code" \
  -d "code=AUTH_CODE_HERE" \
  -d "code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" \
  -d "client_id=dcr_abc123"
```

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
