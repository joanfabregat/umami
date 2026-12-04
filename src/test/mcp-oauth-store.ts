/**
 * In-memory stand-in for ./store, for unit tests only:
 *   vi.mock('@/lib/mcp/oauth/store', async () => (await import('@/test/mcp-oauth-store')).memoryStore);
 */
type Row = Record<string, any>;

const tables = {
  users: [] as Row[],
  clients: [] as Row[],
  grants: [] as Row[],
  codes: [] as Row[],
  tokens: [] as Row[],
};

export function resetMemoryStore() {
  for (const rows of Object.values(tables)) {
    rows.length = 0;
  }
}

export function memoryTables() {
  return tables;
}

export function addUser(user: { id: string; username: string; role?: string }) {
  tables.users.push({ role: 'user', ...user });
}

const remove = (rows: Row[], predicate: (row: Row) => boolean) => {
  let count = 0;

  for (let i = rows.length - 1; i >= 0; i--) {
    if (predicate(rows[i])) {
      rows.splice(i, 1);
      count++;
    }
  }

  return count;
};

export const memoryStore = {
  async findActiveUser(id: string) {
    const user = tables.users.find(row => row.id === id && !row.deletedAt);

    return user ? { id: user.id, username: user.username, role: user.role } : null;
  },
  async findClientByClientId(clientId: string) {
    return tables.clients.find(row => row.clientId === clientId) ?? null;
  },
  async findClientById(id: string) {
    return tables.clients.find(row => row.id === id) ?? null;
  },
  async createClient(data: Row) {
    const row = { ...data, createdAt: new Date(), updatedAt: null };
    tables.clients.push(row);
    return row;
  },
  async upsertClientByClientId(clientId: string, data: Row) {
    const existing = tables.clients.find(row => row.clientId === clientId);

    if (existing) {
      const { id: _id, ...rest } = data;
      Object.assign(existing, rest, { updatedAt: new Date() });
      return existing;
    }

    const row = {
      ...data,
      clientId,
      clientSecretHash: null,
      createdAt: new Date(),
      updatedAt: null,
    };
    tables.clients.push(row);
    return row;
  },
  async deleteUnusedClients(before: Date) {
    return remove(
      tables.clients,
      row =>
        row.createdAt < before &&
        !row.clientId.startsWith('https://') &&
        !tables.grants.some(grant => grant.clientId === row.id),
    );
  },
  async upsertGrant(data: Row) {
    const existing = tables.grants.find(
      row => row.userId === data.userId && row.clientId === data.clientId,
    );

    if (existing) {
      Object.assign(existing, { scope: data.scope, resource: data.resource });
      return existing;
    }

    const row = { ...data, createdAt: new Date(), lastUsedAt: null };
    tables.grants.push(row);
    return row;
  },
  async findGrant(id: string) {
    return tables.grants.find(row => row.id === id) ?? null;
  },
  async touchGrant(id: string) {
    const grant = tables.grants.find(row => row.id === id);

    if (grant) {
      grant.lastUsedAt = new Date();
    }

    return { count: grant ? 1 : 0 };
  },
  async listUserGrants(userId: string) {
    return tables.grants.filter(row => row.userId === userId);
  },
  async deleteGrant(id: string, userId?: string) {
    const count = remove(tables.grants, row => row.id === id && (!userId || row.userId === userId));

    if (count) {
      remove(tables.tokens, row => row.grantId === id);
      remove(tables.codes, row => row.grantId === id);
    }

    return count > 0;
  },
  async createCode(data: Row) {
    const row = { ...data, usedAt: null, createdAt: new Date() };
    tables.codes.push(row);
    return row;
  },
  async findCodeByHash(codeHash: string) {
    return tables.codes.find(row => row.codeHash === codeHash) ?? null;
  },
  async consumeCode(id: string) {
    const code = tables.codes.find(row => row.id === id && !row.usedAt);

    if (code) {
      code.usedAt = new Date();
    }

    return !!code;
  },
  async createTokens(rows: Row[]) {
    for (const row of rows) {
      tables.tokens.push({ ...row, usedAt: null, createdAt: new Date() });
    }

    return { count: rows.length };
  },
  async findTokenByHash(tokenHash: string) {
    return tables.tokens.find(row => row.tokenHash === tokenHash) ?? null;
  },
  async consumeRefreshToken(id: string) {
    const token = tables.tokens.find(row => row.id === id && row.type === 'refresh' && !row.usedAt);

    if (token) {
      token.usedAt = new Date();
    }

    return !!token;
  },
  async deleteTokenFamily(familyId: string) {
    return { count: remove(tables.tokens, row => row.familyId === familyId) };
  },
  async deleteExpired(grantId: string) {
    const now = new Date();
    remove(tables.tokens, row => row.grantId === grantId && row.expiresAt < now);
    remove(tables.codes, row => row.grantId === grantId && row.expiresAt < now);
  },
};
