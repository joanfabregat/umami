/** OAuth error (RFC 6749 section 5.2, RFC 7591 section 3.2.2, RFC 8707). */
export class McpOAuthError extends Error {
  constructor(
    readonly error: string,
    readonly description: string,
    readonly status = 400,
  ) {
    super(description);
  }
}

export const OAUTH_NO_STORE_HEADERS = {
  'cache-control': 'no-store',
  pragma: 'no-cache',
};

export const OAUTH_CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type, mcp-protocol-version',
  'access-control-max-age': '86400',
};

export function oauthJson(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return Response.json(body, {
    status,
    headers: { ...OAUTH_NO_STORE_HEADERS, ...OAUTH_CORS_HEADERS, ...headers },
  });
}

export function oauthErrorResponse(error: unknown, headers: Record<string, string> = {}) {
  if (error instanceof McpOAuthError) {
    return oauthJson(
      { error: error.error, error_description: error.description },
      error.status,
      error.error === 'invalid_client' && error.status === 401
        ? { 'www-authenticate': 'Basic realm="Umami MCP"', ...headers }
        : headers,
    );
  }

  return oauthJson({ error: 'server_error', error_description: 'Internal server error.' }, 500);
}

export function oauthPreflight() {
  return new Response(null, { status: 204, headers: OAUTH_CORS_HEADERS });
}

export function oauthNotFound() {
  return new Response(null, { status: 404 });
}
