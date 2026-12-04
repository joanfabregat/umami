import { oauthJson, oauthPreflight } from '@/lib/mcp/oauth/errors';
import { oauthEndpoint, readForm } from '@/lib/mcp/oauth/http';
import { handleTokenRequest } from '@/lib/mcp/oauth/token';

export const dynamic = 'force-dynamic';

/** Token endpoint: authorization_code (with PKCE) and refresh_token grants. */
export const POST = oauthEndpoint(async request => {
  const form = await readForm(request);

  return oauthJson(await handleTokenRequest(form, request.headers.get('authorization')));
});

export const OPTIONS = oauthPreflight;
