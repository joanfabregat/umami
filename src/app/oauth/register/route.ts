import { registerClient } from '@/lib/mcp/oauth/clients';
import { isDynamicRegistrationEnabled } from '@/lib/mcp/oauth/config';
import { McpOAuthError, oauthJson, oauthNotFound, oauthPreflight } from '@/lib/mcp/oauth/errors';
import { oauthEndpoint } from '@/lib/mcp/oauth/http';

export const dynamic = 'force-dynamic';

/** Dynamic client registration (RFC 7591). */
export const POST = oauthEndpoint(async request => {
  if (!isDynamicRegistrationEnabled()) {
    return oauthNotFound();
  }

  let body: unknown;

  try {
    body = await request.json();
  } catch {
    throw new McpOAuthError('invalid_client_metadata', 'Request body must be JSON.');
  }

  return oauthJson(await registerClient(body), 201);
});

export const OPTIONS = oauthPreflight;
