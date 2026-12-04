import { oauthJson } from '@/lib/mcp/oauth/errors';
import { oauthEndpoint } from '@/lib/mcp/oauth/http';
import { requireSessionUser } from '@/lib/mcp/oauth/session';
import { listUserGrants } from '@/lib/mcp/oauth/store';

export const dynamic = 'force-dynamic';

/** Apps the signed-in user has authorized to use the MCP endpoint. */
export const GET = oauthEndpoint(async request => {
  const user = await requireSessionUser(request);

  return oauthJson(await listUserGrants(user.id));
});
