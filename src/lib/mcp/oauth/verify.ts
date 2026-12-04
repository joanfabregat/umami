import { isSameResource } from './config';
import { findActiveUser, findClientById, findGrant, findTokenByHash, touchGrant } from './store';
import { hashCredential, isMcpOAuthAccessToken } from './tokens';

const LAST_USED_INTERVAL_MS = 5 * 60 * 1000;

export interface VerifiedAccessToken {
  token: string;
  user: { id: string; username: string; role: string };
  grantId: string;
  clientId: string;
  clientName: string;
  scopes: string[];
  /** Seconds since the epoch. */
  expiresAt: number;
  resource: string;
}

/**
 * Validates an access token. With `expectedResource`, the token must have been issued for it
 * (audience check, RFC 8707). Returns null for anything invalid, expired or revoked.
 */
export async function verifyAccessToken(
  token: string | null | undefined,
  expectedResource?: string,
): Promise<VerifiedAccessToken | null> {
  if (!isMcpOAuthAccessToken(token)) {
    return null;
  }

  const row = await findTokenByHash(hashCredential(token));

  if (row?.type !== 'access' || row.expiresAt.getTime() <= Date.now()) {
    return null;
  }

  if (expectedResource !== undefined && !isSameResource(row.resource, expectedResource)) {
    return null;
  }

  const grant = await findGrant(row.grantId);

  if (!grant) {
    return null;
  }

  const [user, client] = await Promise.all([
    findActiveUser(grant.userId),
    findClientById(grant.clientId),
  ]);

  if (!user || !client) {
    return null;
  }

  if (Date.now() - (grant.lastUsedAt?.getTime() ?? 0) > LAST_USED_INTERVAL_MS) {
    touchGrant(grant.id).catch(() => undefined);
  }

  return {
    token,
    user: { id: user.id, username: user.username, role: user.role },
    grantId: grant.id,
    clientId: client.clientId,
    clientName: client.clientName,
    scopes: row.scope.split(' ').filter(Boolean),
    expiresAt: Math.floor(row.expiresAt.getTime() / 1000),
    resource: row.resource,
  };
}
