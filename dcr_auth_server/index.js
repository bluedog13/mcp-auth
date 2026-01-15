import express from "express";
import crypto from "crypto";
import jwt from "jsonwebtoken";

const app = express();
const PORT = process.env.PORT || 3001;

// JWT Configuration
const JWT_EXPIRATION = 3600; // 1 hour in seconds
const KEY_ID = crypto.randomUUID(); // Unique key identifier

// Generate RSA key pair at startup (ephemeral for demo)
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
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

const publicKeyJwk = pemToJwk(publicKey, KEY_ID);

/**
 * Generate a signed JWT access token
 */
function generateJwtToken({ clientId, subject, scope, audience }) {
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

// Parse form and JSON data
app.use(express.urlencoded({ extended: false }));

// In-memory stores
const registeredClients = new Map(); // client_id -> client metadata
const authorizationCodes = new Map(); // code -> { client_id, redirect_uri, expires_at, scope, subject }

// Generate a random authorization code
function generateAuthorizationCode() {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * Validate PKCE code_verifier against stored code_challenge
 * Uses S256 method: BASE64URL(SHA256(code_verifier)) == code_challenge
 */
function validatePKCE(codeVerifier, codeChallenge, challengeMethod) {
  if (!codeChallenge) {
    // No PKCE was used during authorization - skip validation
    return true;
  }

  if (!codeVerifier) {
    // PKCE was used but no verifier provided
    return false;
  }

  if (challengeMethod === "S256" || !challengeMethod) {
    // S256 is the default and recommended method
    const hash = crypto.createHash("sha256").update(codeVerifier).digest();
    const expectedChallenge = hash.toString("base64url");
    return expectedChallenge === codeChallenge;
  } else if (challengeMethod === "plain") {
    // Plain method (not recommended, but supported)
    return codeVerifier === codeChallenge;
  }

  return false;
}

// Very permissive CORS for demo/testing purposes
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

// OAuth Authorization Server Metadata (with registration_endpoint for DCR)
app.get("/.well-known/oauth-authorization-server", (req, res) => {
  const issuer = process.env.ISSUER || `http://localhost:${PORT}`;
  res.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    registration_endpoint: `${issuer}/register`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    token_endpoint_auth_methods_supported: ["none"],
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256", "plain"],  // PKCE support
  });
});

// JWKS endpoint for public key retrieval
app.get("/.well-known/jwks.json", (req, res) => {
  res.json({
    keys: [publicKeyJwk],
  });
});

/**
 * Dynamic Client Registration endpoint (RFC 7591)
 * Ref: https://datatracker.ietf.org/doc/html/rfc7591#section-2
 *    : https://datatracker.ietf.org/doc/html/rfc7591#section-3.1
 */
app.post("/register", express.json(), (req, res) => {
  const { redirect_uris, client_name, grant_types, response_types } = req.body || {};

  // Validate redirect_uris (required)
  if (!redirect_uris || !Array.isArray(redirect_uris) || redirect_uris.length === 0) {
    return res.status(400).json({
      error: "invalid_redirect_uri",
      error_description: "redirect_uris array is required",
    });
  }

  // Validate each redirect_uri is a valid URL
  for (const uri of redirect_uris) {
    try {
      new URL(uri);
    } catch {
      return res.status(400).json({
        error: "invalid_redirect_uri",
        error_description: `Invalid redirect_uri: ${uri}`,
      });
    }
  }

  // Generate client credentials
  const clientId = "dcr_" + crypto.randomBytes(16).toString("hex");
  const issuedAt = Math.floor(Date.now() / 1000);

  const clientMetadata = {
    client_id: clientId,
    client_id_issued_at: issuedAt,
    redirect_uris,
    client_name: client_name || "DCR Client",
    response_types: response_types || ["code"],
    grant_types: grant_types || ["authorization_code"],
    token_endpoint_auth_method: "none",
  };

  // Store the registered client
  registeredClients.set(clientId, clientMetadata);

  // eslint-disable-next-line no-console
  console.log(`Registered new client: ${clientId} (${clientMetadata.client_name})`);

  res.status(201).json(clientMetadata);
});

/**
 * Validate that the client_id is registered and redirect_uri matches
 */
function validateClient(clientId, redirectUri) {
  const client = registeredClients.get(clientId);
  if (!client) {
    throw new Error("invalid_client: client_id is not registered");
  }

  if (!redirectUri) {
    throw new Error("invalid_request: redirect_uri is required");
  }

  const match = client.redirect_uris.find((u) => u === redirectUri);
  if (!match) {
    throw new Error(
      "invalid_request: redirect_uri MUST exactly match one of the registered redirect_uris"
    );
  }

  return client;
}

/**
 * Show login form for OAuth authorization
 */
function showLoginForm(req, res, params, error = null) {
  const hiddenFields = Object.entries(params)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${v || ""}">`)
    .join("\n    ");

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(`
<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>OAuth Login - DCR Server</title>
    <style>
      body { font-family: sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }
      form { border: 1px solid #ddd; padding: 20px; border-radius: 8px; }
      input { width: 100%; padding: 8px; margin: 8px 0; box-sizing: border-box; }
      button { background: #28a745; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; width: 100%; }
      button:hover { background: #218838; }
      .error { color: red; margin-bottom: 10px; }
      .badge { background: #28a745; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.8em; }
    </style>
  </head>
  <body>
    <h1>OAuth Login <span class="badge">DCR</span></h1>
    ${error ? `<div class="error">${error}</div>` : ""}
    <form method="POST" action="/authorize">
      ${hiddenFields}
      <label>Username:</label>
      <input type="text" name="username" required autofocus>
      <label>Password:</label>
      <input type="password" name="password" required>
      <button type="submit">Login</button>
    </form>
    <p style="font-size: 0.9em; color: #666; margin-top: 20px;">
      Demo credentials: <strong>admin</strong> / <strong>admin</strong>
    </p>
  </body>
</html>
  `);
}

async function handleAuthorize(req, res, params) {
  const {
    client_id: clientId,
    redirect_uri,
    response_type,
    state,
    scope,
    username,
    password,
    code_challenge,        // PKCE: challenge sent by client
    code_challenge_method  // PKCE: "S256" or "plain"
  } = params;

  try {
    if (!clientId) {
      throw new Error("invalid_request: client_id is required");
    }
    if (!response_type) {
      throw new Error("invalid_request: response_type is required");
    }

    // For simplicity we only support the authorization code flow here
    if (response_type !== "code") {
      throw new Error("unsupported_response_type: only response_type=code is supported");
    }

    // Validate the client is registered and redirect_uri matches
    validateClient(String(clientId), String(redirect_uri));

    // If this is a login POST, validate credentials
    if (req.method === "POST" && username && password) {
      // Simple demo: only accept admin/admin
      if (username !== "admin" || password !== "admin") {
        return showLoginForm(req, res, params, "Invalid username or password");
      }

      // Login successful - generate authorization code and redirect
      const code = generateAuthorizationCode();
      const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes

      // Store the code with associated metadata (including PKCE)
      authorizationCodes.set(code, {
        client_id: String(clientId),
        redirect_uri: String(redirect_uri),
        expires_at: expiresAt,
        scope: scope || "openid",
        subject: username,
        code_challenge: code_challenge || null,              // PKCE
        code_challenge_method: code_challenge_method || null // PKCE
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

/**
 * Authorization endpoint (GET)
 */
app.get("/authorize", async (req, res) => {
  await handleAuthorize(req, res, req.query);
});

/**
 * Authorization endpoint (POST)
 */
app.post("/authorize", async (req, res) => {
  await handleAuthorize(req, res, req.body || {});
});

/**
 * Token endpoint - exchanges authorization code for access token
 * Ref: https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.3
 *    : https://datatracker.ietf.org/doc/html/rfc7636#section-4.6 (PKCE)
 */
app.post("/token", express.urlencoded({ extended: false }), (req, res) => {
  const {
    grant_type,
    code,
    code_verifier,  // PKCE: proof that client created the challenge
    client_id,      // Must match the code's client_id
    redirect_uri    // Must match the code's redirect_uri
  } = req.body || {};

  if (grant_type !== "authorization_code") {
    return res.status(400).json({
      error: "unsupported_grant_type",
      error_description: "Only authorization_code is supported in this demo",
    });
  }

  if (!code) {
    return res.status(400).json({
      error: "invalid_request",
      error_description: "Authorization code is required",
    });
  }

  // Look up the code in our store
  const codeData = authorizationCodes.get(String(code));

  if (!codeData) {
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "Invalid authorization code",
    });
  }

  // Check if code has expired
  if (Date.now() > codeData.expires_at) {
    authorizationCodes.delete(String(code)); // Clean up expired code
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "Authorization code has expired",
    });
  }

  // Validate client_id matches (if provided)
  if (client_id && client_id !== codeData.client_id) {
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "client_id does not match the authorization request",
    });
  }

  // Validate redirect_uri matches (if provided)
  if (redirect_uri && redirect_uri !== codeData.redirect_uri) {
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "redirect_uri does not match the authorization request",
    });
  }

  // PKCE validation: verify code_verifier against stored code_challenge
  if (!validatePKCE(code_verifier, codeData.code_challenge, codeData.code_challenge_method)) {
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "PKCE validation failed: code_verifier is invalid",
    });
  }

  // Code is valid - delete it (one-time use) and issue token
  authorizationCodes.delete(String(code));

  // Generate JWT access token
  const accessToken = generateJwtToken({
    clientId: codeData.client_id,
    subject: codeData.subject || codeData.client_id,
    scope: codeData.scope || "openid",
    audience: process.env.TOKEN_AUDIENCE || "http://localhost:8000/mcp",
  });

  // Return access token
  res.json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: JWT_EXPIRATION,
  });
});

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`DCR test OAuth server listening on port ${PORT}`);
});
