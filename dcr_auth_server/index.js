import express from "express";
import crypto from "crypto";

import {
  JWT_EXPIRATION,
  publicKeyJwk,
  registeredClients,
  authorizationCodes,
  generateJwtToken,
  validatePKCE,
  handleAuthorize,
} from "./helpers.js";

const app = express();
const PORT = process.env.PORT || 3001;

// Parse form and JSON data
app.use(express.urlencoded({ extended: false }));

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
  const {
    redirect_uris,
    client_name,
    grant_types,
    response_types,
  } = req.body || {};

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
    redirect_uri,   // Must match the code's redirect_uri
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
    scope: codeData.scope || "mcp:tools",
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
