import { isApiKeyBlockedPath } from '@/lib/api-key';
import { ROLES } from '@/lib/constants';
import { isMcpOAuthEnabled } from './config';
import { MCP_DISPATCH_PROOF_HEADER, verifyDispatchProof } from './tokens';
import { verifyAccessToken } from './verify';

/**
 * Authenticates an API request made with an MCP OAuth access token. Such tokens are bound to
 * the MCP endpoint (RFC 8707), so they are only honoured for API calls the MCP endpoint
 * dispatched in-process after validating the token; those calls carry an HMAC proof that
 * external callers cannot produce. Permissions are the token owner's, with the same
 * restrictions as an API key.
 */
export async function checkMcpOAuthAuth(request: Request, token: string) {
  if (!isMcpOAuthEnabled()) {
    return null;
  }

  if (!verifyDispatchProof(token, request.headers.get(MCP_DISPATCH_PROOF_HEADER))) {
    return null;
  }

  if (isApiKeyBlockedPath(new URL(request.url).pathname)) {
    return null;
  }

  const verified = await verifyAccessToken(token);

  if (!verified) {
    return null;
  }

  return {
    token,
    user: { ...verified.user, isAdmin: verified.user.role === ROLES.admin },
    authType: 'oauth' as const,
    oauth: { grantId: verified.grantId, clientId: verified.clientId },
  };
}
