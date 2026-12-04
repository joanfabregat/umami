import { isMcpOAuthEnabled } from '@/lib/mcp/oauth/config';
import {
  McpOAuthError,
  oauthErrorResponse,
  oauthJson,
  oauthNotFound,
} from '@/lib/mcp/oauth/errors';
import { requireSessionUser } from '@/lib/mcp/oauth/session';
import { deleteGrant } from '@/lib/mcp/oauth/store';

export const dynamic = 'force-dynamic';

/** Revokes an authorized app with all of its tokens. */
export async function DELETE(
  request: Request,
  { params }: { params: Promise<{ grantId: string }> },
) {
  if (!isMcpOAuthEnabled()) {
    return oauthNotFound();
  }

  try {
    const user = await requireSessionUser(request);
    const { grantId } = await params;

    if (!/^[0-9a-f-]{36}$/i.test(grantId) || !(await deleteGrant(grantId, user.id))) {
      throw new McpOAuthError('not_found', 'Authorized app not found.', 404);
    }

    return oauthJson({ ok: true });
  } catch (error) {
    return oauthErrorResponse(error);
  }
}
