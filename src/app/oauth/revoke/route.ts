import { oauthJson, oauthPreflight } from '@/lib/mcp/oauth/errors';
import { oauthEndpoint, readForm } from '@/lib/mcp/oauth/http';
import { handleRevocationRequest } from '@/lib/mcp/oauth/token';

export const dynamic = 'force-dynamic';

/** Token revocation (RFC 7009). */
export const POST = oauthEndpoint(async request => {
  const form = await readForm(request);

  await handleRevocationRequest(form, request.headers.get('authorization'));

  return oauthJson({});
});

export const OPTIONS = oauthPreflight;
