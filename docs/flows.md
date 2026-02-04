# OAuth Flow Quick Reference

## DCR Complete Flow Overview

```_
1. POST /register        → Create client (DCR) - get client_id

2. GET /authorize        → Show login form

3. POST /authorize       → Submit credentials, validate

4. Redirect to           → Browser opens vscode://callback?code=abc123
   redirect_uri

5. POST /token           → Exchange code for access_token

6. Use token             → Call MCP server with Authorization: Bearer <token>
```

## Visual Flow

```_
┌────────────────┐     ┌────────────────┐     ┌────────────────┐
│ 1. Register    │────>│ 2-4. Authorize │────>│ 5. Token       │
│    client      │     │    (login)     │     │    exchange    │
└────────────────┘     └────────────────┘     └────────────────┘
                                                     │
                                                     ▼
                                              ┌────────────────┐
                                              │ 6. Use token   │
                                              │    with MCP    │
                                              └────────────────┘
```

---

## CIMD Complete Flow Overview

```_
1. GET /authorize        → Auth server fetches client metadata from client_id URL
                           (e.g., https://vscode.dev/.well-known/oauth-client)

2. GET /authorize        → Show login form

3. POST /authorize       → Submit credentials, validate

4. Redirect to           → Browser opens vscode://callback?code=abc123
   redirect_uri

5. POST /token           → Exchange code for access_token

6. Use token             → Call MCP server with Authorization: Bearer <token>
```

## CIMD Visual Flow

```_
┌────────────────┐     ┌────────────────┐     ┌────────────────┐
│ No registration│     │ 1-3. Authorize │────>│ 4. Token       │
│ (CIMD hosted)  │     │ (fetches CIMD) │     │    exchange    │
└────────────────┘     └────────────────┘     └────────────────┘
                                                     │
                                                     ▼
                                              ┌────────────────┐
                                              │ 5. Use token   │
                                              │    with MCP    │
                                              └────────────────┘
```

## CIMD Notes

- **No registration step**: Client metadata is pre-hosted at a well-known URL (the `client_id` itself is the URL).
- **Auth server fetches CIMD**: During authorization, the server fetches `client_id` URL to get client metadata.
- **Same client, multiple servers**: VSCode hosts one CIMD, reused across all MCP servers.
- **Scopes requested per-server**: Each authorization flow requests scopes needed for that specific MCP server.
