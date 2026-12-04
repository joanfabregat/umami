import type { AuthInfo } from '@umami/mcp';
import { isApiKey, isApiKeyEnabled } from '@/lib/api-key';
import { checkApiKeyAuth, getBearerToken } from '@/lib/auth';
import {
  getMcpResourceUrl,
  getProtectedResourceMetadataUrl,
  isMcpOAuthEnabled,
  MCP_OAUTH_SCOPE,
} from '@/lib/mcp/oauth/config';
import { isMcpOAuthAccessToken } from '@/lib/mcp/oauth/tokens';

export type McpAuthResult =
  | { ok: true; authInfo: AuthInfo; userId: string }
  | {
      ok: false;
      status: 401;
      error: string;
      description: string;
      /** Set when OAuth is enabled, so clients can discover the authorization server. */
      resourceMetadataUrl?: string;
    };

/**
 * The embedded MCP endpoint accepts self-hosted API keys and, with MCP_OAUTH_ENABLED=1,
 * OAuth access tokens issued by this instance for this endpoint.
 */
export async function authenticateMcpRequest(request: Request): Promise<McpAuthResult> {
  const token = getBearerToken(request);
  const oauth = isMcpOAuthEnabled();
  const discovery = oauth
    ? { resourceMetadataUrl: getProtectedResourceMetadataUrl(request.headers) }
    : {};

  if (!token) {
    return {
      ok: false,
      status: 401,
      error: 'invalid_request',
      description: oauth ? 'Missing bearer token.' : 'Missing bearer API key.',
      ...discovery,
    };
  }

  if (oauth && isMcpOAuthAccessToken(token)) {
    // Loaded on demand: the token store pulls in the database client.
    const { verifyAccessToken } = await import('@/lib/mcp/oauth/verify');
    const verified = await verifyAccessToken(token, getMcpResourceUrl(request.headers));

    if (!verified) {
      return {
        ok: false,
        status: 401,
        error: 'invalid_token',
        description: 'Invalid or expired access token.',
        ...discovery,
      };
    }

    return {
      ok: true,
      userId: verified.user.id,
      authInfo: {
        token,
        clientId: verified.clientId,
        scopes: verified.scopes,
        expiresAt: verified.expiresAt,
        resource: new URL(verified.resource),
        extra: { userId: verified.user.id, authType: 'oauth', grantId: verified.grantId },
      },
    };
  }

  if (!isApiKeyEnabled() || !isApiKey(token)) {
    return {
      ok: false,
      status: 401,
      error: 'invalid_token',
      description: oauth ? 'Invalid token.' : 'Invalid API key.',
      ...discovery,
    };
  }

  const auth = await checkApiKeyAuth(request, token);

  if (!auth?.user?.id) {
    return {
      ok: false,
      status: 401,
      error: 'invalid_token',
      description: 'Invalid API key.',
      ...discovery,
    };
  }

  return {
    ok: true,
    userId: auth.user.id,
    authInfo: {
      token,
      clientId: `api-key:${auth.apiKey.id}`,
      scopes: [],
      extra: { userId: auth.user.id, authType: 'api-key' },
    },
  };
}

function quote(value: string) {
  return value.replace(/[\\"]/g, '\\$&');
}

export function mcpAuthErrorResponse(result: McpAuthResult) {
  if (result.ok) {
    throw new Error('mcpAuthErrorResponse called with a successful result.');
  }

  const failure = result as Extract<McpAuthResult, { ok: false }>;
  let challenge = `Bearer realm="Umami MCP", error="${failure.error}"`;

  if (failure.resourceMetadataUrl) {
    challenge +=
      `, error_description="${quote(failure.description)}"` +
      `, scope="${MCP_OAUTH_SCOPE}"` +
      `, resource_metadata="${quote(failure.resourceMetadataUrl)}"`;
  }

  return Response.json(
    { error: failure.error, error_description: failure.description },
    {
      status: failure.status,
      headers: {
        'www-authenticate': challenge,
        'cache-control': 'no-store',
      },
    },
  );
}
