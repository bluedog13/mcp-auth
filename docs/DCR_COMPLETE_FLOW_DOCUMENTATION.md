# Dynamic Client Registration (DCR) - Complete Flow Documentation

## Step 1: Initial MCP Server Request (Unauthorized)

**Actor:** MCP Client (VS Code etc)

```bash
curl -i -X POST http://localhost:8000/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {
            "roots": {
                "listChanged": true
            },
            "sampling": {},
            "elicitation": {}
        },
        "clientInfo": {
            "name": "Visual Studio Code - Insiders",
            "version": "1.104.0-insider"
        }
    }
}'
```

**Response:**

```
HTTP/1.1 401 Unauthorized
content-type: application/json
www-authenticate: Bearer error="invalid_token", error_description="Authentication required", resource_metadata="http://localhost:8000/.well-known/oauth-protected-resource"

{"error": "invalid_token", "error_description": "Authentication required"}
```

The 401 response includes the `www-authenticate` header pointing to the OAuth resource metadata endpoint.

---

## Step 2: Fetch OAuth Protected Resource Metadata

**Actor:** MCP Client

```bash
curl http://localhost:8000/.well-known/oauth-protected-resource | jq
```

**Response:**

```json
{
  "resource": "http://localhost:8000/mcp",
  "authorization_servers": [
    "http://localhost:3001"
  ],
  "scopes_supported": [
    "mcp:tools"
  ],
  "bearer_methods_supported": [
    "header"
  ]
}
```

This tells the client which authorization server to use and what scopes are available.

---

## Step 3: Discover OAuth Authorization Server Metadata

**Actor:** MCP Client

```bash
curl http://localhost:3001/.well-known/oauth-authorization-server | jq
```

**Response:**

```json
{
  "issuer": "http://localhost:3001",
  "authorization_endpoint": "http://localhost:3001/authorize",
  "token_endpoint": "http://localhost:3001/token",
  "registration_endpoint": "http://localhost:3001/register",
  "jwks_uri": "http://localhost:3001/.well-known/jwks.json",
  "token_endpoint_auth_methods_supported": ["none"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "code_challenge_methods_supported": ["S256", "plain"]
}
```

The client now knows all the endpoints needed for registration and authentication.

---

## Step 4: Client Registration & Authentication with DCR Auth Server

**Actor:** MCP Client

### 4a. Generate PKCE Parameters (First Step)

Before any API calls, generate PKCE values for security:

```python
# Generate these FIRST, before registration or any API calls
import base64, hashlib, secrets

code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode('utf-8').rstrip('=')
code_challenge = base64.urlsafe_b64encode(
    hashlib.sha256(code_verifier.encode()).digest()
).decode('utf-8').rstrip('=')

# Keep code_verifier secret - you'll need it for token exchange
# Only code_challenge will be sent in the authorization request
```

### 4b. Dynamic Client Registration

The client registers itself with the authorization server:

```bash
curl -X POST http://localhost:3001/register \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "Visual Studio Code - Insiders",             # <- "My app name"
    "grant_types": ["authorization_code"],                      # <- "How I'll get tokens"
    "response_types": ["code"],                                 # <- "I want auth codes"
    "redirect_uris": ["http://127.0.0.1:33418/"]                # <- "Where to send me back"
  }'
```

**Response:**

```json
{
  "client_id": "dcr_a1b2c3d4e5f6789012345678901234567",
  "client_name": "Visual Studio Code - Insiders",
  "client_id_issued_at": 1735929600,
  "redirect_uris": ["http://127.0.0.1:33418/"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none"
}
```

### 4c. User Authorization Request

**Actor:** End User (via Browser)

Direct the user to the authorization endpoint using the PKCE challenge from step 4a.

**Browser URL (NOT curl - requires user interaction):**

```
http://localhost:3001/authorize?
  response_type=code                                           # <- "I want an authorization code"
  client_id=dcr_a1b2c3d4e5f6789012345678901234567              # <- "This is who I am" (from DCR)
  code_challenge=QRtizJtsvi7GZKDjRWiL2HTRzmrPm0dOJvqH3sW-F4M   # <- From step 4a (My fingerprint)
  code_challenge_method=S256                                   # <- "I used SHA256 to make it"
  scope=mcp:tools                                              # <- "I need these permissions"
  redirect_uri=http%3A%2F%2F127.0.0.1%3A33418%2F               # <- "Send me back here"
  state=7DzLdNPtNdiklctf5T03lQ%3D%3D                           # <- "My tracking number"
```

**User Actions:**

1. Opens this URL in a browser
2. Logs in with their credentials (demo: `admin` / `admin`)
3. Gets redirected to the callback URL

**Redirect Response:**

```
http://127.0.0.1:33418/?code=AUTH_CODE_XYZ123&state=7DzLdNPtNdiklctf5T03lQ%3D%3D
```

### 4d. Token Exchange

**Actor:** MCP Client

Exchange the authorization code for tokens using the code_verifier from step 4a:

```bash
curl -X POST http://localhost:3001/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&\                          # <- "I'm trading an auth code"
      code=AUTH_CODE_XYZ123&\                                  # <- "Here's my auth code"
      redirect_uri=http%3A%2F%2F127.0.0.1%3A33418%2F&\         # <- "Same callback as before"
      client_id=dcr_a1b2c3d4e5f6789012345678901234567&\        # <- "This is who I am"
      code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" # <- "Proof I made the challenge"
```

**Response:**

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjEyMzQ1Njc4OSJ9.eyJzdWIiOiJhZG1pbiIsImNsaWVudF9pZCI6ImRjcl9hMWIyYzNkNGU1ZjY3ODkwMTIzNDU2Nzg5MDEyMzQ1NjciLCJzY29wZSI6Im1jcDp0b29scyIsImV4cCI6MTczNTkzMzIwMCwiaWF0IjoxNzM1OTI5NjAwLCJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjMwMDEiLCJhdWQiOiJodHRwOi8vbG9jYWxob3N0OjgwMDAvbWNwIn0.signature_here",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

---

## Step 5: Authenticated MCP Session

**Actor:** MCP Client

Now establish an authenticated MCP session with the server. This involves a sequence of standard MCP protocol calls:

### 5a. Initialize Connection

```bash
curl http://localhost:8000/mcp \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2025-06-18",
      "capabilities": {
        "roots": {
          "listChanged": true
        },
        "sampling": {},
        "elicitation": {}
      },
      "clientInfo": {
        "name": "Visual Studio Code - Insiders",
        "version": "1.104.0-insider"
      }
    }
  }'
```

**Response:**

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2025-06-18",
    "capabilities": {
      "experimental": {},
      "prompts": {
        "listChanged": false
      },
      "resources": {
        "subscribe": false,
        "listChanged": false
      },
      "tools": {
        "listChanged": false
      }
    },
    "serverInfo": {
      "name": "DCR Demo MCP Server",
      "version": "1.0.0"
    },
    "instructions": "This is a demo MCP server for testing Dynamic Client Registration (DCR) flows. It provides simple tools to verify authentication is working correctly."
  }
}
```

### 5b. Send Initialization Complete Notification

```bash
curl http://localhost:8000/mcp \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "method": "notifications/initialized",
    "jsonrpc": "2.0"
  }'
```

### 5c. Discover Available Tools

```bash
curl http://localhost:8000/mcp \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/list",
    "params": {}
  }'
```

**Response:**

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "tools": [
      {
        "name": "echo",
        "description": "Echo back the input message.",
        "inputSchema": {
          "properties": {
            "message": {
              "title": "Message",
              "type": "string"
            }
          },
          "required": ["message"],
          "type": "object"
        }
      },
      {
        "name": "get_weather",
        "description": "Get current weather for a city using Open-Meteo API.",
        "inputSchema": {
          "properties": {
            "city": {
              "title": "City",
              "type": "string"
            }
          },
          "required": ["city"],
          "type": "object"
        }
      },
      {
        "name": "get_posts",
        "description": "Get posts from JSONPlaceholder API.",
        "inputSchema": {
          "properties": {
            "user_id": {
              "title": "User ID",
              "type": "integer"
            }
          },
          "type": "object"
        }
      }
    ]
  }
}
```

### 5d. Discover Available Prompts

```bash
curl http://localhost:8000/mcp \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "prompts/list",
    "params": {}
  }'
```

**Response:**

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "prompts": []
  }
}
```

### 5e. Use MCP Tools (Example)

Once the session is established, you can call available tools:

```bash
curl http://localhost:8000/mcp \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..." \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {
      "name": "echo",
      "arguments": {
        "message": "Hello from authenticated client!"
      }
    }
  }'
```

**Response:**

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"ok\": true, \"message\": \"Hello from authenticated client!\", \"echoed_by\": \"DCR Demo MCP Server\", \"authenticated_user\": \"admin\"}"
      }
    ],
    "isError": false
  }
}
```

---

## Complete Flow Diagram (ASCII)

```
┌─────────┐       ┌─────────────────┐      ┌──────────────┐      ┌──────┐
│  Client │       │   MCP Server    │      │ Auth Server  │      │ User │
└────┬────┘       └────────┬────────┘      └──────┬───────┘      └───┬──┘
     │                     │                      │                  │
     │    Step 1: Initial Request (No Auth)       │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  401 Unauthorized   │                      │                  │
     │  + resource_metadata│                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
     │    Step 2: Get Resource Metadata           │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  Auth Server URL    │                      │                  │
     │  + Scopes Info      │                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
     │    Step 3: OAuth Discovery                 │                  │
     ├────────────────────────────────────────────>                  │
     │                     │                      │                  │
     │  OAuth Config       │                      │                  │
     │  + DCR Endpoint     │                      │                  │
     │<────────────────────────────────────────────                  │
     │                     │                      │                  │
     │    Step 4a: Generate PKCE (Local)           │                 │
     ├─┐                   │                      │                  │
     │ │ code_verifier     │                      │                  │
     │ │ code_challenge    │                      │                  │
     │<┘                   │                      │                  │
     │                     │                      │                  │
     │    Step 4b: Dynamic Client Registration    │                  │
     ├────────────────────────────────────────────>                  │
     │                     │                      │                  │
     │  client_id          │                      │                  │
     │  (no client_secret) │                      │                  │
     │<────────────────────────────────────────────                  │
     │                     │                      │                  │
     │    Step 4c: Authorization Request          │                  │
     ├────────────────────────────────────────────────────────────────>
     │                     │                      │                  │
     │                     │                      │           Approve│
     │                     │                      │<──────────────────
     │                     │                      │                  │
     │  Redirect with      │                      │                  │
     │  Auth Code          │                      │                  │
     │<──────────────────────────────────────────────────────────────┤
     │                     │                      │                  │
     │    Step 4d: Token Exchange (Code + PKCE)   │                  │
     ├────────────────────────────────────────────>                  │
     │                     │                      │                  │
     │  JWT Access Token   │                      │                  │
     │<────────────────────────────────────────────                  │
     │                     │                      │                  │
     │    Step 5: Authenticated MCP Session       │                  │
     ├────────────────────>│                      │                  │
     │  5a. Initialize     │                      │                  │
     │  + Bearer Token     ├──┐                   │                  │
     │                     │  │ Validate JWT      │                  │
     │                     │<─┘                   │                  │
     │                     │                      │                  │
     │  Initialize Response│                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
     │  5b. Notification   │                      │                  │
     │  /initialized       │                      │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  5c. Tools/list     │                      │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  Tools Response     │                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
     │  5d. Prompts/list   │                      │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  Prompts Response   │                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
     │  5e. Tools/call     │                      │                  │
     │  (Example usage)    │                      │                  │
     ├────────────────────>│                      │                  │
     │                     │                      │                  │
     │  Tool Response      │                      │                  │
     │<────────────────────┤                      │                  │
     │                     │                      │                  │
```

---

## Detailed Flow Breakdown (ASCII)

```
┌──────────────────────────────────────────────────────────────────────┐
│                         DISCOVERY PHASE (Steps 1-3)                  │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  Client                MCP Server              Auth Server           │
│    │                      │                        │                 │
│    │───POST /mcp─────────>│                        │                 │
│    │                      │                        │                 │
│    │<──401 + WWW-Auth─────│                        │                 │
│    │                      │                        │                 │
│    │───GET /.well-known──>│                        │                 │
│    │                      │                        │                 │
│    │<──Auth Server URL────│                        │                 │
│    │                      │                        │                 │
│    │───GET /.well-known/oauth-authorization-server>│                 │
│    │                      │                        │                 │
│    │<──OAuth Config───────────────────────────────│                 │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│                    REGISTRATION & AUTH (Step 4)                      │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  Client                                        Auth Server           │
│    │                                               │                 │
│    ├─┐ Generate PKCE (FIRST):                      │                 │
│    │ │ - code_verifier (random)                    │                 │
│    │ │ - code_challenge (SHA256 hash)              │                 │
│    │<┘                                             │                 │
│    │                                               │                 │
│    │───POST /register────────────────────────────>│                 │
│    │   {client_name, redirect_uris}               │                 │
│    │                                               │                 │
│    │<──{client_id: "dcr_abc123..."}───────────────│                 │
│    │                                               │                 │
│    │   Browser Redirect to:                        │                 │
│    │   /authorize?client_id=...                    │                 │
│    │   &code_challenge=...&state=...               │                 │
│    ├───────────────────────────────────────────────>                 │
│    │                                               │                 │
│    │                    [User Login & Consent]     │                 │
│    │                                               │                 │
│    │<──Callback with code=AUTH_CODE_XYZ────────────│                 │
│    │                                               │                 │
│    │───POST /token─────────────────────────────────>                 │
│    │   {code, client_id, code_verifier}            │                 │
│    │                                               │                 │
│    │<──{access_token: "JWT..."}───────────────────│                 │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│                  AUTHENTICATED MCP SESSION (Step 5)                  │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  Client                MCP Server                                    │
│    │                       │                                         │
│    │───5a. Initialize─────>│                                         │
│    │   Authorization:      │                                         │
│    │   Bearer JWT_TOKEN    ├──┐                                      │
│    │                       │  │ 1. Extract JWT                       │
│    │                       │  │ 2. Verify signature                  │
│    │                       │  │ 3. Check expiration                  │
│    │                       │  │ 4. Validate scopes                   │
│    │                       │<─┘                                      │
│    │                       │                                         │
│    │<──Initialize Response─│                                         │
│    │   (capabilities)      │                                         │
│    │                       │                                         │
│    │───5b. Notification───>│                                         │
│    │   /initialized        │                                         │
│    │                       │                                         │
│    │───5c. Tools/list─────>│                                         │
│    │                       │                                         │
│    │<──Tools Response──────│                                         │
│    │   (available tools)   │                                         │
│    │                       │                                         │
│    │───5d. Prompts/list───>│                                         │
│    │                       │                                         │
│    │<──Prompts Response────│                                         │
│    │   (available prompts) │                                         │
│    │                       │                                         │
│    │───5e. Tools/call─────>│                                         │
│    │   (use discovered     │                                         │
│    │    tools)             │                                         │
│    │                       │                                         │
│    │<──Tool Response───────│                                         │
│    │   (actual results)    │                                         │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Key Security Features

1. **No Client Secret Storage**: Uses PKCE for public clients
2. **Dynamic Registration**: No pre-configuration required
3. **JWT Token Validation**: MCP server validates tokens using JWKS
4. **State Parameter**: CSRF protection during authorization flow

This complete DCR flow enables secure, dynamic client authentication without requiring pre-shared secrets or manual client registration.
