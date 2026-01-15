# CIMD OAuth Authorization Server

A **minimal OAuth 2.0 authorization server** that implements the **OAuth Client ID Metadata Document (CIMD)** protocol. This server is designed for:

- **Testing MCP authentication flows** with CIMD-based client discovery
- **Demonstrating the CIMD spec** locally
- Serving as a **reference implementation** for experimentation and learning

The protocol specification is described at: https://oauth.net/2/client-id-metadata-document/

---

## Features

- **Client ID as URL (CIMD)**
  - Accepts `client_id` values that are **HTTPS URLs** pointing to a JSON client metadata document
  - Validates URLs according to the spec's **Client Identifier** rules

- **Client Metadata Document Validation**
  - Fetches and validates JSON metadata from the `client_id` URL
  - Enforces CIMD rules:
    - `client_id` must match the document URL exactly
    - Shared secrets are forbidden
    - Redirect URI exact matching
    - `grant_types` must include `authorization_code` (if present)
    - `response_types` must include `code` (if present)

- **PKCE (Proof Key for Code Exchange)**
  - Requires PKCE for all authorization requests (public clients)
  - Supports S256 challenge method only
  - Validates code_verifier at token exchange

- **JWT Access Tokens**
  - Issues signed JWT access tokens using RS256
  - Generates ephemeral RSA key pair at startup
  - Exposes public key via JWKS endpoint for token verification

- **OAuth 2.0 Endpoints**
  - `/.well-known/oauth-authorization-server` - Authorization server metadata
  - `/.well-known/jwks.json` - JSON Web Key Set for token verification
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
- `node-fetch` - Fetches client metadata documents
- `jsonwebtoken` - JWT signing

---

## Running the Server

```bash
npm start
```

The server listens on `http://localhost:3000` by default.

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
  "issuer": "http://localhost:3000",
  "authorization_endpoint": "http://localhost:3000/authorize",
  "token_endpoint": "http://localhost:3000/token",
  "jwks_uri": "http://localhost:3000/.well-known/jwks.json",
  "client_id_metadata_document_supported": true,
  "token_endpoint_auth_methods_supported": ["none"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "code_challenge_methods_supported": ["S256"]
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

### Authorization Endpoint

**GET/POST** `/authorize`

Parameters:

- `client_id` (required) - HTTPS URL to client metadata document
- `redirect_uri` (required) - Must match one in client metadata
- `response_type` (required) - Only `code` is supported
- `code_challenge` (required) - PKCE challenge: `BASE64URL(SHA256(code_verifier))`
- `code_challenge_method` (optional) - Only `S256` is supported (default)
- `state` (optional) - Echoed back in redirect
- `scope` (optional) - Requested scopes

Flow:

1. Validates `client_id` URL format
2. Fetches and validates client metadata document
3. Validates `redirect_uri` against registered URIs
4. Validates PKCE `code_challenge` is present
5. Shows login form (demo credentials: `admin` / `admin`)
6. On successful login, redirects with authorization code

### Token Endpoint

**POST** `/token`

Content-Type: `application/x-www-form-urlencoded`

Parameters:

- `grant_type` (required) - Only `authorization_code` supported
- `code` (required) - Authorization code from `/authorize`
- `code_verifier` (required) - PKCE verifier (43-128 character random string)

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
- `client_id` - Client ID URL
- `scope` - Granted scopes
- `exp`, `iat` - Expiration and issued-at timestamps

---

## CIMD Flow

```
┌─────────┐                              ┌──────────────┐
│  Client │                              │ CIMD Server  │
└────┬────┘                              └──────┬───────┘
     │                                          │
     │ GET /.well-known/oauth-authorization-server
     ├─────────────────────────────────────────>│
     │                                          │
     │ { client_id_metadata_document_supported: true,
     │   code_challenge_methods_supported: ["S256"] }
     │<─────────────────────────────────────────┤
     │                                          │
     │ Generate code_verifier (random string)   │
     │ code_challenge = BASE64URL(SHA256(verifier))
     │                                          │
     │ GET /authorize?client_id=https://...     │
     │     &code_challenge=...&code_challenge_method=S256
     ├─────────────────────────────────────────>│
     │                                          │
     │         ┌────────────────────────────────┤
     │         │ Fetch client metadata from URL │
     │         │ Validate PKCE code_challenge   │
     │         └────────────────────────────────┤
     │                                          │
     │ [Login form → user authenticates]        │
     │                                          │
     │ Redirect with ?code=...                  │
     │<─────────────────────────────────────────┤
     │                                          │
     │ POST /token { code, code_verifier }      │
     ├─────────────────────────────────────────>│
     │                                          │
     │         ┌────────────────────────────────┤
     │         │ Verify: SHA256(verifier) ==    │
     │         │         stored code_challenge  │
     │         └────────────────────────────────┤
     │                                          │
     │ { access_token: "<jwt>" }                │
     │<─────────────────────────────────────────┤
```

**Key difference from DCR:** The client does not register dynamically. Instead, the client hosts its metadata at an HTTPS URL, and the `client_id` **is** that URL. The server fetches and validates the metadata document during authorization.

---

## Client Metadata Document

To use this server, host a client metadata document at an **HTTPS URL**:

```json
{
  "client_id": "https://example.com/my-app/client-metadata.json",
  "redirect_uris": ["http://127.0.0.1:8080/callback"],
  "response_types": ["code"],
  "grant_types": ["authorization_code"],
  "token_endpoint_auth_method": "none"
}
```

**Requirements:**

- `client_id` must be the **exact URL** where the document is hosted
- `redirect_uris` must include your callback URL
- Do **not** include `client_secret` or `client_secret_expires_at`
- Do **not** use `client_secret_*` auth methods

You can host this on GitHub (raw file URL), Gist, or any HTTPS static host.

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Server port |
| `ISSUER` | `http://localhost:PORT` | OAuth issuer URL |
| `TOKEN_AUDIENCE` | `http://localhost:8000/mcp` | JWT audience claim |

---

## Testing with MCP

This server is designed to work with MCP servers that require OAuth authentication:

1. Start this CIMD server: `npm start`
2. Configure your MCP server to use this as the OAuth provider
3. The MCP client will discover endpoints via `/.well-known/oauth-authorization-server`
4. The MCP server can verify tokens using the JWKS endpoint

---

## Using HTTPS Tunnels (Optional)

For testing with external clients that require HTTPS:

1. Start the server: `npm start`
2. Start ngrok: `ngrok http 3000`
3. Use the ngrok HTTPS URL as your authorization server

Update your client metadata `redirect_uris` to match the tunnel URL if needed.

---

## CIMD Validation Rules

This server enforces all **MUST/MUST NOT** rules from the CIMD spec:

**Client ID URL must:**

- Use `https` scheme
- Contain a non-empty path
- Not contain `.` or `..` path segments
- Not contain a fragment (`#`)
- Not contain username or password

**Client Metadata must:**

- Contain `client_id` matching the document URL exactly
- Not use shared-secret auth methods (`client_secret_*`)
- Not include `client_secret` or `client_secret_expires_at`
- Include `redirect_uris` array for redirect validation
- Include `authorization_code` in `grant_types` (if `grant_types` is present)
- Include `code` in `response_types` (if `response_types` is present)

**PKCE Requirements:**

- `code_challenge` is required on all authorization requests
- Only `S256` challenge method is supported
- `code_verifier` must be provided at token exchange
