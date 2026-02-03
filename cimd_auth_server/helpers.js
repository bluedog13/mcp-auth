import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import fetch from "node-fetch";

// JWT Configuration
export const JWT_EXPIRATION = 3600; // 1 hour in seconds
export const KEY_ID = crypto.randomUUID(); // Unique key identifier

// Generate RSA key pair at startup (ephemeral for demo)
export const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

// Export public key as JWK for JWKS endpoint
function pemToJwk(pemKey, kid) {
  const keyObject = crypto.createPublicKey(pemKey);
  const jwk = keyObject.export({ format: "jwk" });
  return {
    ...jwk,
    kid: kid,
    use: "sig",
    alg: "RS256",
  };
}

export const publicKeyJwk = pemToJwk(publicKey, KEY_ID);

// In-memory store for authorization codes: code -> { client_id, redirect_uri, expires_at }
export const authorizationCodes = new Map();

/**
 * Generate a signed JWT access token
 */
export function generateJwtToken({ clientId, subject, scope, audience }) {
  const PORT = process.env.PORT || 3000;
  const issuer = process.env.ISSUER || `http://localhost:${PORT}`;
  const now = Math.floor(Date.now() / 1000);

  const payload = {
    iss: issuer,
    sub: subject || clientId,
    aud: audience || "account",
    exp: now + JWT_EXPIRATION,
    iat: now,
    scope: scope,
    client_id: clientId,
    azp: clientId,
  };

  return jwt.sign(payload, privateKey, {
    algorithm: "RS256",
    keyid: KEY_ID,
  });
}

/**
 * Generate a random authorization code
 */
export function generateAuthorizationCode() {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * Validate that the client_id is a URL that meets CIMD mandatory requirements.
 * See Section 3. Client Identifier.
 */
export function validateClientIdUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("invalid_client_id: client_id must be a valid URL");
  }

  // MUST have https scheme
  if (url.protocol !== "https:") {
    throw new Error("invalid_client_id: client_id URL MUST use https scheme");
  }

  // MUST contain a path component (cannot be empty or just "/")
  if (!url.pathname || url.pathname === "/") {
    throw new Error("invalid_client_id: client_id URL MUST contain a path component");
  }

  // MUST NOT contain single-dot or double-dot path segments
  const segments = url.pathname.split("/");
  if (segments.some((s) => s === "." || s === "..")) {
    throw new Error(
      "invalid_client_id: client_id URL MUST NOT contain single-dot or double-dot path segments"
    );
  }

  // MUST NOT contain a fragment component
  if (url.hash) {
    throw new Error("invalid_client_id: client_id URL MUST NOT contain a fragment component");
  }

  // MUST NOT contain a username or password
  if (url.username || url.password) {
    throw new Error(
      "invalid_client_id: client_id URL MUST NOT contain a username or password component"
    );
  }

  return url.toString();
}

/**
 * Fetch and validate the client metadata document from the client_id URL.
 * Implements MUST / MUST NOT rules from Section 4.1.
 */
export async function fetchAndValidateClientMetadata(clientIdUrl) {
  const res = await fetch(clientIdUrl, {
    method: "GET",
    headers: {
      Accept: "application/json, application/*+json",
    },
  });

  if (!res.ok) {
    throw new Error("invalid_client: failed to fetch client metadata document");
  }

  let json;
  try {
    json = await res.json();
  } catch {
    throw new Error("invalid_client: client metadata document is not valid JSON");
  }

  if (typeof json !== "object" || json === null || Array.isArray(json)) {
    throw new Error("invalid_client: client metadata document must be a JSON object");
  }

  // MUST contain a client_id property equal to the URL of the document
  if (!Object.prototype.hasOwnProperty.call(json, "client_id")) {
    throw new Error("invalid_client: client metadata document MUST contain client_id");
  }
  if (json.client_id !== clientIdUrl) {
    throw new Error(
      "invalid_client: client_id property in metadata document MUST match the document URL"
    );
  }

  // MUST NOT include certain token_endpoint_auth_method values
  const forbiddenAuthMethods = new Set([
    "client_secret_post",
    "client_secret_basic",
    "client_secret_jwt",
  ]);

  if (json.token_endpoint_auth_method) {
    if (forbiddenAuthMethods.has(json.token_endpoint_auth_method)) {
      throw new Error(
        "invalid_client: token_endpoint_auth_method MUST NOT be a shared secret based method"
      );
    }
    // Be conservative and disallow any method starting with client_secret_
    if (String(json.token_endpoint_auth_method).startsWith("client_secret_")) {
      throw new Error(
        "invalid_client: token_endpoint_auth_method MUST NOT be a shared secret based method"
      );
    }
  }

  // client_secret and client_secret_expires_at MUST NOT be used
  if (Object.prototype.hasOwnProperty.call(json, "client_secret")) {
    throw new Error("invalid_client: client_secret MUST NOT be present in client metadata");
  }
  if (Object.prototype.hasOwnProperty.call(json, "client_secret_expires_at")) {
    throw new Error(
      "invalid_client: client_secret_expires_at MUST NOT be present in client metadata"
    );
  }

  // Validate grant_types if present (defaults to ["authorization_code"] per RFC 7591)
  if (json.grant_types && !json.grant_types.includes("authorization_code")) {
    throw new Error(
      "invalid_client: client does not support authorization_code grant type"
    );
  }

  // Validate response_types if present (defaults to ["code"] per RFC 7591)
  if (json.response_types && !json.response_types.includes("code")) {
    throw new Error(
      "invalid_client: client does not support code response type"
    );
  }

  return json;
}

/**
 * Very small in-memory registration view: we don't persist,
 * but we validate redirect_uri against metadata.redirect_uris
 * at authorization time, per RFC9700 (exact match requirement).
 */
export function validateRedirectUri(requestedRedirectUri, metadata) {
  if (!requestedRedirectUri) {
    throw new Error("invalid_request: redirect_uri is required");
  }
  const redirectUris = metadata.redirect_uris;
  if (!Array.isArray(redirectUris) || redirectUris.length === 0) {
    throw new Error("invalid_client: client metadata must include redirect_uris array");
  }
  const match = redirectUris.find((u) => u === requestedRedirectUri);
  if (!match) {
    throw new Error(
      "invalid_request: redirect_uri MUST exactly match one of the registered redirect_uris"
    );
  }
}

/**
 * Validate PKCE code_verifier against stored code_challenge (S256)
 */
export function validatePKCE(codeVerifier, codeChallenge) {
  const computedChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier)
    .digest("base64url");

  return computedChallenge === codeChallenge;
}

/**
 * Show login form for OAuth authorization
 */
export function showLoginForm(_req, res, params, error = null) {
  const { client_id } = params;
  // Preserve all params in hidden fields so we can redirect after login
  const hiddenFields = Object.entries(params)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${v || ""}">`)
    .join("\n    ");

  // Extract client name from client_id URL for display
  const clientName = client_id ? new URL(client_id).hostname : "Unknown Client";

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(`
<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Sign In - CIMD Auth Server</title>
    <style>
      * { box-sizing: border-box; margin: 0; padding: 0; }
      body {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        min-height: 100vh;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
      }
      .card {
        background: white;
        border-radius: 16px;
        box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.25);
        width: 100%;
        max-width: 400px;
        padding: 40px;
      }
      .logo {
        width: 60px;
        height: 60px;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        border-radius: 12px;
        margin: 0 auto 24px;
        display: flex;
        align-items: center;
        justify-content: center;
      }
      .logo svg { width: 32px; height: 32px; fill: white; }
      h1 {
        font-size: 24px;
        font-weight: 600;
        color: #1a202c;
        text-align: center;
        margin-bottom: 8px;
      }
      .subtitle {
        color: #718096;
        text-align: center;
        font-size: 14px;
        margin-bottom: 32px;
      }
      .client-info {
        background: #f7fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 12px 16px;
        margin-bottom: 24px;
        font-size: 13px;
        color: #4a5568;
      }
      .client-info strong { color: #2d3748; }
      .form-group { margin-bottom: 20px; }
      label {
        display: block;
        font-size: 14px;
        font-weight: 500;
        color: #374151;
        margin-bottom: 6px;
      }
      input[type="text"], input[type="password"] {
        width: 100%;
        padding: 12px 16px;
        border: 2px solid #e2e8f0;
        border-radius: 8px;
        font-size: 16px;
        transition: border-color 0.2s, box-shadow 0.2s;
        outline: none;
      }
      input[type="text"]:focus, input[type="password"]:focus {
        border-color: #667eea;
        box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
      }
      button {
        width: 100%;
        padding: 14px 24px;
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border: none;
        border-radius: 8px;
        font-size: 16px;
        font-weight: 600;
        cursor: pointer;
        transition: transform 0.2s, box-shadow 0.2s;
      }
      button:hover {
        transform: translateY(-1px);
        box-shadow: 0 10px 20px -10px rgba(102, 126, 234, 0.5);
      }
      button:active { transform: translateY(0); }
      .error {
        background: #fed7d7;
        color: #c53030;
        padding: 12px 16px;
        border-radius: 8px;
        margin-bottom: 20px;
        font-size: 14px;
        border: 1px solid #feb2b2;
      }
      .demo-hint {
        margin-top: 24px;
        padding-top: 20px;
        border-top: 1px solid #e2e8f0;
        text-align: center;
        font-size: 13px;
        color: #718096;
      }
      .demo-hint code {
        background: #edf2f7;
        padding: 2px 6px;
        border-radius: 4px;
        font-family: monospace;
        color: #4a5568;
      }
    </style>
  </head>
  <body>
    <div class="card">
      <div class="logo">
        <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
          <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/>
        </svg>
      </div>
      <h1>Sign In</h1>
      <p class="subtitle">Authorize access to your account</p>

      <div class="client-info">
        <strong>${clientName}</strong> is requesting access to your account
      </div>

      ${error ? `<div class="error">${error}</div>` : ""}

      <form method="POST" action="/authorize">
        ${hiddenFields}
        <div class="form-group">
          <label for="username">Username</label>
          <input type="text" id="username" name="username" required autofocus placeholder="Enter your username">
        </div>
        <div class="form-group">
          <label for="password">Password</label>
          <input type="password" id="password" name="password" required placeholder="Enter your password">
        </div>
        <button type="submit">Sign In</button>
      </form>

      <div class="demo-hint">
        Demo credentials: <code>admin</code> / <code>admin</code>
      </div>
    </div>
  </body>
</html>
  `);
}

/**
 * Handle authorization request (both GET and POST)
 */
export async function handleAuthorize(req, res, params) {
  const {
    client_id: rawClientId,
    redirect_uri,
    response_type,
    state,
    scope,
    username,
    password,
    code_challenge,
    code_challenge_method
  } = params;

  try {
    if (!rawClientId) {
      throw new Error("invalid_request: client_id is required");
    }
    if (!response_type) {
      throw new Error("invalid_request: response_type is required");
    }

    // For simplicity we only support the authorization code flow here
    if (response_type !== "code") {
      throw new Error("unsupported_response_type: only response_type=code is supported");
    }

    const clientIdUrl = validateClientIdUrl(String(rawClientId));
    const metadata = await fetchAndValidateClientMetadata(clientIdUrl);
    validateRedirectUri(String(redirect_uri), metadata);

    // PKCE is required for public clients (CIMD clients are always public)
    if (!code_challenge) {
      throw new Error("invalid_request: code_challenge is required (PKCE)");
    }
    // Only S256 is supported
    if (code_challenge_method && code_challenge_method !== "S256") {
      throw new Error("invalid_request: only S256 code_challenge_method is supported");
    }

    // If this is a login POST, validate credentials
    if (req.method === "POST" && username && password) {
      // Simple demo: only accept admin/admin
      if (username !== "admin" || password !== "admin") {
        return showLoginForm(req, res, params, "Invalid username or password");
      }

      // Login successful - generate authorization code and redirect
      const code = generateAuthorizationCode();
      const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes

      // Store the code with associated metadata
      authorizationCodes.set(code, {
        client_id: clientIdUrl,
        redirect_uri: String(redirect_uri),
        expires_at: expiresAt,
        scope: scope || "mcp:tools",
        subject: username,
        code_challenge: String(code_challenge),
      });

      // Redirect to callback with code
      const url = new URL(String(redirect_uri));
      url.searchParams.set("code", code);
      if (state) {
        url.searchParams.set("state", String(state));
      }

      return res.redirect(url.toString());
    }

    // GET request - show login form
    showLoginForm(req, res, params);
  } catch (err) {
    const message = err instanceof Error ? err.message : "server_error";
    res.status(400).json({ error: "invalid_request", error_description: message });
  }
}
