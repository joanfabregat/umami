import { getBaseUrl } from '@/lib/get-base-url';

type HeaderStore = Pick<Headers, 'get'>;

/** The single scope this authorization server issues. Tokens carry the user's own permissions. */
export const MCP_OAUTH_SCOPE = 'mcp';

export const TOKEN_ENDPOINT_AUTH_METHODS = [
  'none',
  'client_secret_post',
  'client_secret_basic',
] as const;

export type TokenEndpointAuthMethod = (typeof TOKEN_ENDPOINT_AUTH_METHODS)[number];

export const ACCESS_TOKEN_TTL_SECONDS = 60 * 60;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const AUTHORIZATION_CODE_TTL_SECONDS = 60;
export const CONSENT_TICKET_TTL_SECONDS = 10 * 60;
/** How long a fetched client ID metadata document is trusted before it is fetched again. */
export const CLIENT_METADATA_TTL_SECONDS = 60 * 60;
/** Dynamically registered clients that never got a grant are removed after this long. */
export const UNUSED_CLIENT_TTL_SECONDS = 7 * 24 * 60 * 60;

/**
 * Redirect URIs accepted when MCP_OAUTH_REDIRECT_URIS is not set. A `*` matches one path
 * segment. Loopback (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) entries match any
 * port (RFC 8252 section 7.3).
 */
export const DEFAULT_REDIRECT_URIS = [
  // Claude (claude.ai web, desktop and mobile apps).
  'https://claude.ai/api/mcp/auth_callback',
  // ChatGPT connectors: stable callback and per-connector callbacks.
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'https://chatgpt.com/connector/oauth/*',
];

/** Hosts whose URL-formatted client IDs (client ID metadata documents) may be fetched. */
export const DEFAULT_CLIENT_METADATA_HOSTS = ['claude.ai', 'chatgpt.com'];

function parseList(value: string | undefined) {
  return (value ?? '')
    .split(/[\s,]+/)
    .map(item => item.trim())
    .filter(Boolean);
}

export function isMcpOAuthEnabled() {
  return process.env.MCP_ENABLED === '1' && process.env.MCP_OAUTH_ENABLED === '1';
}

export function getRedirectUriAllowlist() {
  const configured = parseList(process.env.MCP_OAUTH_REDIRECT_URIS);

  return configured.length ? configured : DEFAULT_REDIRECT_URIS;
}

export function getClientMetadataHosts() {
  const value = process.env.MCP_OAUTH_CLIENT_METADATA_HOSTS;

  // An explicitly empty value turns client ID metadata documents off.
  if (value !== undefined) {
    return parseList(value).map(host => host.toLowerCase());
  }

  return DEFAULT_CLIENT_METADATA_HOSTS;
}

export function isDynamicRegistrationEnabled() {
  return process.env.MCP_OAUTH_DYNAMIC_REGISTRATION !== '0';
}

function trimSlashes(value: string) {
  return value.replace(/\/+$/, '');
}

/**
 * Public base URL of this Umami instance (origin + BASE_PATH), used as the OAuth issuer.
 * MCP_OAUTH_BASE_URL pins it; otherwise it is derived from the request like the rest of the app.
 */
export function getPublicBaseUrl(headers?: HeaderStore) {
  const configured = process.env.MCP_OAUTH_BASE_URL;

  if (configured) {
    return trimSlashes(new URL(configured).href);
  }

  const basePath = trimSlashes(process.env.BASE_PATH ?? '');

  return `${getBaseUrl(headers).origin}${basePath}`;
}

export function getIssuer(headers?: HeaderStore) {
  return getPublicBaseUrl(headers);
}

/** Canonical URI of the MCP endpoint: the `resource` (RFC 8707) tokens are bound to. */
export function getMcpResourceUrl(headers?: HeaderStore) {
  return `${getPublicBaseUrl(headers)}/mcp`;
}

/** RFC 9728 metadata URL for the MCP endpoint, as advertised in WWW-Authenticate. */
export function getProtectedResourceMetadataUrl(headers?: HeaderStore) {
  return `${getPublicBaseUrl(headers)}/.well-known/oauth-protected-resource/mcp`;
}

export function getOAuthEndpoints(headers?: HeaderStore) {
  const base = getPublicBaseUrl(headers);

  return {
    authorization: `${base}/oauth/authorize`,
    token: `${base}/oauth/token`,
    registration: `${base}/oauth/register`,
    revocation: `${base}/oauth/revoke`,
  };
}

/** Compares resource indicators: case-insensitive scheme and host, no fragment or trailing slash. */
export function normalizeResource(value: string) {
  try {
    const url = new URL(value);
    const path = url.pathname.replace(/\/+$/, '');

    return `${url.origin}${path}${url.search}`;
  } catch {
    return null;
  }
}

export function isSameResource(a: string, b: string) {
  const left = normalizeResource(a);

  return left !== null && left === normalizeResource(b);
}
