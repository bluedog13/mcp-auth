import express from "express";

import {
  JWT_EXPIRATION,
  publicKeyJwk,
  authorizationCodes,
  generateJwtToken,
  validatePKCE,
  handleAuthorize,
} from "./helpers.js";

const app = express();
const PORT = process.env.PORT || 3000;

// Parse form data
app.use(express.urlencoded({ extended: false }));

// Very permissive CORS for demo/testing purposes so browser-based
// clients can call the server from different origins (useful for local testing).
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  res.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

// Minimal Authorization Server Metadata
app.get("/.well-known/oauth-authorization-server", (req, res) => {
  const issuer = process.env.ISSUER || `http://localhost:${PORT}`;
  res.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    client_id_metadata_document_supported: true,
    token_endpoint_auth_methods_supported: ["none"],
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    code_challenge_methods_supported: ["S256"],
  });
});

// JWKS endpoint for public key retrieval
app.get("/.well-known/jwks.json", (req, res) => {
  res.json({
    keys: [publicKeyJwk],
  });
});

/**
 * Minimal /authorize endpoint (GET)
 * This does not implement full OAuth, but demonstrates CIMD-based
 * client registration handling and validation.
 */
app.get("/authorize", async (req, res) => {
  await handleAuthorize(req, res, req.query);
});

/**
 * Minimal /authorize endpoint (POST)
 * Handles both OAuth client POST requests and login form submissions.
 */
app.post("/authorize", async (req, res) => {
  await handleAuthorize(req, res, req.body || {});
});

/**
 * Token endpoint - exchanges authorization code for access token
 */
app.post("/token", express.urlencoded({ extended: false }), (req, res) => {
  const { grant_type, code, code_verifier } = req.body || {};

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

  if (!code_verifier) {
    return res.status(400).json({
      error: "invalid_request",
      error_description: "code_verifier is required (PKCE)",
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

  // Validate PKCE code_verifier against stored code_challenge (S256)
  if (!validatePKCE(code_verifier, codeData.code_challenge)) {
    authorizationCodes.delete(String(code)); // Invalid attempt, delete the code
    return res.status(400).json({
      error: "invalid_grant",
      error_description: "code_verifier does not match code_challenge",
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
  console.log(`CIMD test OAuth server listening on port ${PORT}`);
});
