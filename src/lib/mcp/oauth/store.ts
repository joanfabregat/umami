import type { Prisma } from '@/generated/prisma/client';
import prisma from '@/lib/prisma';

/*
 * Persistence for MCP OAuth. Tables have no Prisma relations (the schema uses relationMode
 * "prisma"), so related rows are removed explicitly here.
 */

export type TokenType = 'access' | 'refresh';

const db = () => prisma.client;

export function findActiveUser(id: string) {
  return db().user.findUnique({
    where: { id, deletedAt: null },
    select: { id: true, username: true, role: true },
  });
}

export function findClientByClientId(clientId: string) {
  return db().mcpOAuthClient.findUnique({ where: { clientId } });
}

export function findClientById(id: string) {
  return db().mcpOAuthClient.findUnique({ where: { id } });
}

export function createClient(data: {
  id: string;
  clientId: string;
  clientSecretHash: string | null;
  clientName: string;
  clientUri: string | null;
  redirectUris: string[];
  tokenEndpointAuthMethod: string;
  metadata: Prisma.InputJsonObject;
}) {
  return db().mcpOAuthClient.create({ data });
}

export function upsertClientByClientId(
  clientId: string,
  data: {
    id: string;
    clientName: string;
    clientUri: string | null;
    redirectUris: string[];
    tokenEndpointAuthMethod: string;
    metadata: Prisma.InputJsonObject;
  },
) {
  const { id, ...rest } = data;

  return db().mcpOAuthClient.upsert({
    where: { clientId },
    create: { id, clientId, clientSecretHash: null, ...rest },
    // Touch updatedAt even if nothing changed: it records when the document was last fetched.
    update: { ...rest, updatedAt: new Date() },
  });
}

/** Removes dynamically registered clients older than `before` that no user ever authorized. */
export async function deleteUnusedClients(before: Date) {
  const candidates = await db().mcpOAuthClient.findMany({
    where: { createdAt: { lt: before }, clientId: { not: { startsWith: 'https://' } } },
    select: { id: true },
    take: 500,
  });

  if (!candidates.length) {
    return 0;
  }

  const ids = candidates.map(({ id }) => id);
  const used = await db().mcpOAuthGrant.findMany({
    where: { clientId: { in: ids } },
    select: { clientId: true },
  });
  const usedIds = new Set(used.map(({ clientId }) => clientId));
  const unused = ids.filter(id => !usedIds.has(id));

  if (!unused.length) {
    return 0;
  }

  const { count } = await db().mcpOAuthClient.deleteMany({ where: { id: { in: unused } } });

  return count;
}

export function upsertGrant(data: {
  id: string;
  userId: string;
  clientId: string;
  scope: string;
  resource: string;
}) {
  const { id, userId, clientId, scope, resource } = data;

  return db().mcpOAuthGrant.upsert({
    where: { userId_clientId: { userId, clientId } },
    create: { id, userId, clientId, scope, resource },
    update: { scope, resource },
  });
}

export function findGrant(id: string) {
  return db().mcpOAuthGrant.findUnique({ where: { id } });
}

export function touchGrant(id: string) {
  return db().mcpOAuthGrant.updateMany({ where: { id }, data: { lastUsedAt: new Date() } });
}

export async function listUserGrants(userId: string) {
  const grants = await db().mcpOAuthGrant.findMany({
    where: { userId },
    orderBy: { createdAt: 'desc' },
  });

  if (!grants.length) {
    return [];
  }

  const clients = await db().mcpOAuthClient.findMany({
    where: { id: { in: grants.map(({ clientId }) => clientId) } },
    select: { id: true, clientId: true, clientName: true, clientUri: true },
  });
  const byId = new Map(clients.map(client => [client.id, client]));

  return grants.map(grant => {
    const client = byId.get(grant.clientId);

    return {
      id: grant.id,
      clientName: client?.clientName ?? 'Unknown client',
      clientUri: client?.clientUri ?? null,
      scope: grant.scope,
      createdAt: grant.createdAt,
      lastUsedAt: grant.lastUsedAt,
    };
  });
}

/** Revokes a grant with every code and token issued under it. Returns false if not found. */
export async function deleteGrant(id: string, userId?: string): Promise<boolean> {
  return (await prisma.transaction(async (tx: Prisma.TransactionClient) => {
    const { count } = await tx.mcpOAuthGrant.deleteMany({
      where: { id, ...(userId ? { userId } : {}) },
    });

    if (!count) {
      return false;
    }

    await tx.mcpOAuthToken.deleteMany({ where: { grantId: id } });
    await tx.mcpOAuthCode.deleteMany({ where: { grantId: id } });

    return true;
  })) as unknown as boolean;
}

export function createCode(data: {
  id: string;
  codeHash: string;
  grantId: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  expiresAt: Date;
}) {
  return db().mcpOAuthCode.create({ data });
}

export function findCodeByHash(codeHash: string) {
  return db().mcpOAuthCode.findUnique({ where: { codeHash } });
}

/** Marks a code used. Only the first caller wins, which makes codes single-use under races. */
export async function consumeCode(id: string) {
  const { count } = await db().mcpOAuthCode.updateMany({
    where: { id, usedAt: null },
    data: { usedAt: new Date() },
  });

  return count === 1;
}

export function createTokens(
  rows: {
    id: string;
    tokenHash: string;
    type: TokenType;
    grantId: string;
    familyId: string;
    scope: string;
    resource: string;
    expiresAt: Date;
  }[],
) {
  return db().mcpOAuthToken.createMany({ data: rows });
}

export function findTokenByHash(tokenHash: string) {
  return db().mcpOAuthToken.findUnique({ where: { tokenHash } });
}

/** Marks a refresh token used. Only the first caller wins. */
export async function consumeRefreshToken(id: string) {
  const { count } = await db().mcpOAuthToken.updateMany({
    where: { id, type: 'refresh', usedAt: null },
    data: { usedAt: new Date() },
  });

  return count === 1;
}

/** Revokes every token descended from one authorization code. */
export function deleteTokenFamily(familyId: string) {
  return db().mcpOAuthToken.deleteMany({ where: { familyId } });
}

/** Drops expired codes and tokens of a grant. Used refresh tokens stay until they expire, for reuse detection. */
export async function deleteExpired(grantId: string) {
  const now = new Date();

  await db().mcpOAuthToken.deleteMany({ where: { grantId, expiresAt: { lt: now } } });
  await db().mcpOAuthCode.deleteMany({ where: { grantId, expiresAt: { lt: now } } });
}
