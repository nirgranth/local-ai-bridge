# External OAuth and persistent remote MCP deployment

**For the built-in Web MCP setup (Gemini, Claude, ChatGPT, and other OAuth MCP clients), [start here](../README.md#connect-an-ai-client).** Local AI Bridge can generate or accept a dedicated Client ID and Client Secret, run its own OAuth server and share a fixed hostname through your own proxy or the embedded ngrok SDK. That workflow needs none of the configuration below.

**Leave this off for local testing.** The default installation requires no domain, tunnel or OAuth server. No public endpoint has been provisioned. A local TLS test verifies the resource server. Actual Google linking, issuer configuration and Internet deployment remain operator acceptance checks.

Web AI platforms require public HTTPS endpoints for remote MCP connectors. If you prefer an operator-managed identity provider instead of the built-in OAuth server, configure an external OAuth MCP listener below. Do not extract browser credentials.

## Identity design

For built-in web connectors, standard OAuth 2.1 Authorization Code + PKCE (`S256`) obtains an access token for Gemini, Claude, ChatGPT, Perplexity, VS Code, or any custom HTTPS callback. The authorization server authenticates the user and issues tokens through authorization code flow with PKCE S256. Local AI Bridge acts as the [MCP resource server](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization). It checks the issuer, audience, signature, expiry, subject, registered client and scope. A different user must have a different issuer subject and a dedicated Local AI Bridge client record. The subject comes from the configured authorization server. Local AI Bridge cannot infer the user's provider email or distinguish users sharing the same issuer login.

For this external deployment only, your authorization server handles sign-in, discovery, registration, redirect validation and PKCE. Keep these identities separate from the built-in Web MCP connections. Never provide administrator tokens to the connector.

## Prerequisites and configuration

1. For each external identity use the admin API to POST `/api/v1/mcp/remote-identities` with `{"label":"External","workspace_ids":["<workspace UUID>"]}`. Record the returned `id` for the binding. No bearer is issued. A Web MCP client ID cannot be used here.
2. Configure a trusted OAuth 2.1 server with discovery and authorization code plus PKCE S256. Follow Google's callback and registration requirements. Require a dedicated login per person, enforce consent, restrict registration and issue short-lived RS256 access tokens with `typ=at+jwt`, `iss`, `sub`, `client_id`, `jti`, `iat`, `exp`, a single `aud` matching the exact resource URL, and space-delimited scope containing `mcp:tools`. Maximum token lifetime is one hour. Opaque tokens, ID tokens and Google API keys are rejected.
3. Store the issuer verification key (RSA public key PEM, at least 2048 bits), HTTPS certificate chain and TLS private key in a private location outside all workspaces. Use a certificate valid for the public host. Restrict private key access to the service user. Rotate the pinned public key at issuer key rollover and restart Local AI Bridge.
4. Prepare a private JSON file like this, replacing all examples with your actual values.

```json
{
  "resource": "https://tools.example.org/mcp",
  "issuer": "https://login.example.org",
  "signing_public_key": "C:/LAB-TLS/oauth-public.pem",
  "tls_certificate": "C:/LAB-TLS/chain.pem",
  "tls_private_key": "C:/LAB-TLS/private.key",
  "listen": "127.0.0.1",
  "port": 9443,
  "rate_limit": 0,
  "bindings": [
    {
      "subject": "unique-issuer-subject",
      "client_id": "registered-oauth-client",
      "mcp_client_id": "00000000-0000-4000-8000-000000000001"
    }
  ]
}
```

5. Set `$env:LAB_MCP_TLS_CONFIG = 'C:\LAB-TLS\remote.json'` in a trusted PowerShell session before launching the app from that session. Restart after changes. Invalid configuration blocks startup. The optional `rate_limit` field defaults to `0` (unlimited) or accepts `1–10000` requests/minute. The default secondary listener is TLS on loopback. For a public deployment use an independently secured HTTPS reverse proxy that validates the origin certificate and preserves the exact public Host and Authorization headers. Only expose the secondary listener. **Never forward or tunnel the main Local AI Bridge port.**
6. Confirm the public `/.well-known/oauth-protected-resource/mcp` metadata advertises the correct resource and issuer. An unauthenticated POST to `/mcp` must return 401. Management and health paths must return 404. Confirm the reverse proxy redacts tokens and never logs tool contents.
7. Use the official Connected Apps interface, complete authorization and verify only the assigned workspaces are listed. Repeat with a separate identity. Confirm revoking one client in Local AI Bridge immediately rejects its next request. For a disabled deployment remove the environment variable, stop external forwarding and restart Local AI Bridge.

Local verification uses a temporary certificate, ephemeral signing key and loopback port in `backend/tests/test_remote.py`. No public relay, Google account or permanent certificate is used.
