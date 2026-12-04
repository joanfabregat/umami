# OAuth for the MCP endpoint

Umami's MCP endpoint (`/mcp`) normally takes an API key. With OAuth turned on, Claude and
ChatGPT custom connectors can connect with a browser sign-in instead: the user signs in to
Umami, approves the app on a consent screen, and the app gets tokens that act with that user's
own permissions, exactly like the user's API key. API keys keep working.

Umami is its own authorization server. It implements the
[MCP authorization spec (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization):

- Protected resource metadata (RFC 9728) and authorization server metadata (RFC 8414). A 401
  from `/mcp` carries `WWW-Authenticate: Bearer … resource_metadata="…"`.
- Client ID metadata documents (CIMD), which Claude and ChatGPT prefer, and dynamic client
  registration (RFC 7591).
- Authorization code with PKCE (S256 only), exact redirect URI match, `state`, `iss` in the
  response (RFC 9207), single-use codes that expire after 60 seconds.
- Tokens bound to the `/mcp` URL (RFC 8707). They are rejected everywhere else, including the
  REST API.
- Access tokens last 1 hour. Refresh tokens last 30 days and rotate on every use; reusing an
  old one revokes the whole chain. Revocation endpoint (RFC 7009).
- Only hashes of codes, tokens and client secrets are stored.

## Enable it

1. Run the database migration (`pnpm db:migrate`; the Docker image does this on start).
2. Set:

   ```bash
   MCP_ENABLED=1
   MCP_OAUTH_ENABLED=1
   MCP_OAUTH_BASE_URL=https://analytics.example.com
   ```

3. Serve Umami over HTTPS at that URL.
4. In Claude or ChatGPT, add a custom connector with the URL
   `https://analytics.example.com/mcp` and no API key. The app opens Umami's sign-in and
   consent pages.

Users see and revoke the apps they authorized under **Settings → Authorized apps**.
Revoking an app deletes all of its tokens immediately.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `MCP_OAUTH_ENABLED` | off | `1` turns OAuth on. Needs `MCP_ENABLED=1`. Every OAuth URL returns 404 while it is off. |
| `MCP_OAUTH_BASE_URL` | from the request | Public URL of this instance, e.g. `https://analytics.example.com`. Used as the OAuth issuer and to build the `/mcp` resource URL. Set it in production so that `Host` and `X-Forwarded-*` headers cannot change them. Metadata responses are marked `public, max-age=300` only when it is set, and `private, no-store` otherwise. Include `BASE_PATH` if you use one. |
| `MCP_OAUTH_REDIRECT_URIS` | Claude and ChatGPT callbacks (below) | Comma- or space-separated redirect URIs that clients may use. Setting it replaces the defaults. `*` matches one path segment. Loopback entries (`http://localhost/…`, `http://127.0.0.1/…`) match any port. Other URIs must be `https`. |
| `MCP_OAUTH_CLIENT_METADATA_HOSTS` | `claude.ai chatgpt.com` | Hosts whose client ID metadata documents Umami may fetch. Set it to an empty value to turn CIMD off. Umami only fetches from these hosts, to prevent server-side request forgery. |
| `MCP_OAUTH_DYNAMIC_REGISTRATION` | on | `0` turns off dynamic client registration (`/oauth/register`). Clients that use a client ID metadata document (Claude publishes one) are not affected. Client names from dynamic registration are whatever the client sends; names from metadata documents come from an allowlisted host. |

Default redirect URIs:

| Client | Redirect URI | Source |
| --- | --- | --- |
| Claude (web, desktop, mobile) | `https://claude.ai/api/mcp/auth_callback` | [Claude connector authentication docs](https://claude.com/docs/connectors/building/authentication) |
| ChatGPT | `https://chatgpt.com/connector_platform_oauth_redirect` | OpenAI Apps SDK auth docs |
| ChatGPT (per-connector callback) | `https://chatgpt.com/connector/oauth/*` | OpenAI Apps SDK auth docs |

To also allow Claude Code, which uses a loopback redirect, set:

```bash
MCP_OAUTH_REDIRECT_URIS="https://claude.ai/api/mcp/auth_callback https://chatgpt.com/connector_platform_oauth_redirect https://chatgpt.com/connector/oauth/* http://localhost/callback http://127.0.0.1/callback"
```

## Endpoints

| Path | Purpose |
| --- | --- |
| `/.well-known/oauth-protected-resource/mcp` (and `/.well-known/oauth-protected-resource`) | Protected resource metadata |
| `/.well-known/oauth-authorization-server` | Authorization server metadata |
| `/oauth/authorize` | Sign-in and consent page |
| `/oauth/token` | Token endpoint (`authorization_code`, `refresh_token`) |
| `/oauth/register` | Dynamic client registration |
| `/oauth/revoke` | Token revocation |
| `/oauth/consent`, `/oauth/grants` | Back ends of the consent page and the settings page (browser session only) |

## Notes

- **Scope.** There is a single scope, `mcp`. MCP tools are read-only and run with the user's own
  website and team permissions. Unknown requested scopes are dropped, not rejected.
- **`BASE_PATH`.** RFC 8414 expects the metadata at the host root
  (`/.well-known/oauth-authorization-server/<base-path>`). Next.js serves everything under
  `BASE_PATH`, so with a base path your reverse proxy must map
  `/.well-known/oauth-authorization-server/<base-path>` to
  `/<base-path>/.well-known/oauth-authorization-server`. Without a base path, nothing is needed.
- **Accounts.** Deleting a user invalidates their tokens. Like API keys, OAuth grants survive a
  password change; revoke them in settings if needed.
