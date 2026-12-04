import { beforeEach, describe, expect, test, vi } from 'vitest';
import { secret } from '@/lib/crypto';
import { parseSecureToken } from '@/lib/jwt';
import { addUser, memoryTables, resetMemoryStore } from '@/test/mcp-oauth-store';
import {
  AuthorizationError,
  completeConsent,
  createConsentTicket,
  readConsentTicket,
  validateAuthorizationRequest,
} from './authorize';
import { registerClient } from './clients';
import { checkMcpOAuthAuth } from './dispatch-auth';
import { McpOAuthError } from './errors';
import { createS256Challenge } from './pkce';
import { handleRevocationRequest, handleTokenRequest } from './token';
import { createDispatchProof, hashCredential, MCP_DISPATCH_PROOF_HEADER } from './tokens';
import { verifyAccessToken } from './verify';

vi.mock('@/lib/mcp/oauth/store', async () => (await import('@/test/mcp-oauth-store')).memoryStore);

const ISSUER = 'https://analytics.example.com';
const RESOURCE = `${ISSUER}/mcp`;
const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';
const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const USER = { id: '11111111-1111-4111-8111-111111111111', username: 'alice' };

beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv('APP_SECRET', 'test-secret');
  vi.stubEnv('MCP_ENABLED', '1');
  vi.stubEnv('MCP_OAUTH_ENABLED', '1');
  resetMemoryStore();
  addUser(USER);
});

async function newClient() {
  const { client_id } = await registerClient({
    client_name: 'Claude',
    redirect_uris: [CLAUDE],
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'],
  });

  return client_id;
}

function authorizeParams(clientId: string, overrides: Record<string, string | null> = {}) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: CLAUDE,
    code_challenge: createS256Challenge(VERIFIER),
    code_challenge_method: 'S256',
    state: 'state-1',
    resource: RESOURCE,
    scope: 'mcp',
  });

  for (const [key, value] of Object.entries(overrides)) {
    if (value === null) {
      params.delete(key);
    } else {
      params.set(key, value);
    }
  }

  return params;
}

async function authorize(clientId: string) {
  const request = await validateAuthorizationRequest(authorizeParams(clientId), RESOURCE);
  const ticket = readConsentTicket(createConsentTicket(USER.id, request), USER.id);
  const redirect = new URL(await completeConsent({ ticket, approved: true, issuer: ISSUER }));

  return redirect.searchParams.get('code') as string;
}

function tokenForm(params: Record<string, string>) {
  return new URLSearchParams(params);
}

async function exchange(clientId: string, code: string, verifier = VERIFIER) {
  return handleTokenRequest(
    tokenForm({
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: CLAUDE,
      resource: RESOURCE,
    }),
    null,
  );
}

async function refresh(clientId: string, refreshToken: string) {
  return handleTokenRequest(
    tokenForm({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId }),
    null,
  );
}

describe('authorization request', () => {
  test('accepts a valid request and resolves the granted scope', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(
      authorizeParams(clientId, { scope: 'mcp offline_access' }),
      RESOURCE,
    );

    expect(request).toMatchObject({
      redirectUri: CLAUDE,
      state: 'state-1',
      scope: 'mcp',
      resource: RESOURCE,
    });
  });

  test('defaults resource to the MCP endpoint when the client omits it', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(
      authorizeParams(clientId, { resource: null }),
      RESOURCE,
    );
    expect(request.resource).toBe(RESOURCE);
  });

  test.each([
    ['an unknown client', { client_id: 'umcp_client_unknown' }],
    [
      'an unregistered redirect URI',
      { redirect_uri: 'https://chatgpt.com/connector_platform_oauth_redirect' },
    ],
    ['a redirect URI with a different path', { redirect_uri: `${CLAUDE}/x` }],
  ])('reports %s without redirecting', async (_name, overrides) => {
    const clientId = await newClient();
    const promise = validateAuthorizationRequest(authorizeParams(clientId, overrides), RESOURCE);

    await expect(promise).rejects.toBeInstanceOf(AuthorizationError);
    await expect(promise).rejects.toMatchObject({ redirectUri: undefined });
  });

  test.each([
    ['missing PKCE', { code_challenge: null }, 'invalid_request'],
    ['plain PKCE', { code_challenge_method: 'plain' }, 'invalid_request'],
    ['no PKCE method', { code_challenge_method: null }, 'invalid_request'],
    ['the implicit flow', { response_type: 'token' }, 'unsupported_response_type'],
    ['another resource', { resource: 'https://other.example/mcp' }, 'invalid_target'],
  ])('redirects %s back to the client as an error', async (_name, overrides, error) => {
    const clientId = await newClient();
    const promise = validateAuthorizationRequest(authorizeParams(clientId, overrides), RESOURCE);

    await expect(promise).rejects.toMatchObject({ error, redirectUri: CLAUDE, state: 'state-1' });
  });
});

describe('consent', () => {
  test('the ticket is bound to the user who saw the consent screen', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(authorizeParams(clientId), RESOURCE);
    const ticket = createConsentTicket(USER.id, request);

    expect(() => readConsentTicket(ticket, 'someone-else')).toThrow(McpOAuthError);
    const middle = Math.floor(ticket.length / 2);
    const tampered = `${ticket.slice(0, middle)}${ticket[middle] === 'A' ? 'B' : 'A'}${ticket.slice(middle + 1)}`;
    expect(() => readConsentTicket(tampered, USER.id)).toThrow(McpOAuthError);
    expect(() => readConsentTicket(undefined, USER.id)).toThrow(McpOAuthError);
  });

  test('a ticket cannot be read as a login token', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(authorizeParams(clientId), RESOURCE);
    const ticket = createConsentTicket(USER.id, request);

    // checkAuth parses session tokens this way; a ticket must not decrypt there.
    expect(parseSecureToken(ticket, secret())).toBeNull();
  });

  test('approval returns code, state and iss, and stores only the code hash', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(authorizeParams(clientId), RESOURCE);
    const ticket = readConsentTicket(createConsentTicket(USER.id, request), USER.id);
    const redirect = new URL(await completeConsent({ ticket, approved: true, issuer: ISSUER }));

    expect(`${redirect.origin}${redirect.pathname}`).toBe(CLAUDE);
    expect(redirect.searchParams.get('state')).toBe('state-1');
    expect(redirect.searchParams.get('iss')).toBe(ISSUER);
    const code = redirect.searchParams.get('code') as string;
    expect(code).toMatch(/^umcp_ac_/);

    const [stored] = memoryTables().codes;
    expect(stored.codeHash).toBe(hashCredential(code));
    expect(JSON.stringify(stored)).not.toContain(code);
    expect(stored.expiresAt.getTime() - Date.now()).toBeLessThanOrEqual(60_000);
    expect(memoryTables().grants).toHaveLength(1);
  });

  test('denial returns access_denied and creates nothing', async () => {
    const clientId = await newClient();
    const request = await validateAuthorizationRequest(authorizeParams(clientId), RESOURCE);
    const ticket = readConsentTicket(createConsentTicket(USER.id, request), USER.id);
    const redirect = new URL(await completeConsent({ ticket, approved: false, issuer: ISSUER }));

    expect(redirect.searchParams.get('error')).toBe('access_denied');
    expect(redirect.searchParams.get('iss')).toBe(ISSUER);
    expect(redirect.searchParams.get('code')).toBeNull();
    expect(memoryTables().grants).toHaveLength(0);
  });

  test('re-authorizing the same app reuses its grant', async () => {
    const clientId = await newClient();
    await authorize(clientId);
    await authorize(clientId);
    expect(memoryTables().grants).toHaveLength(1);
  });
});

describe('token endpoint', () => {
  test('exchanges a code for 1 h access and 30 day refresh tokens, stored hashed', async () => {
    const clientId = await newClient();
    const tokens = await exchange(clientId, await authorize(clientId));

    expect(tokens).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: 'mcp' });
    expect(tokens.access_token).toMatch(/^umcp_at_/);
    expect(tokens.refresh_token).toMatch(/^umcp_rt_/);

    const stored = memoryTables().tokens;
    expect(stored.map(row => row.type).sort()).toEqual(['access', 'refresh']);
    expect(JSON.stringify(stored)).not.toContain(tokens.access_token);
    expect(JSON.stringify(stored)).not.toContain(tokens.refresh_token);
    const refreshRow = stored.find(row => row.type === 'refresh');
    expect(refreshRow.expiresAt.getTime() - Date.now()).toBeGreaterThan(29 * 24 * 3600 * 1000);
  });

  test('rejects a wrong PKCE verifier', async () => {
    const clientId = await newClient();
    const code = await authorize(clientId);

    await expect(exchange(clientId, code, 'A'.repeat(43))).rejects.toMatchObject({
      error: 'invalid_grant',
    });
  });

  test('codes are single use; a replay revokes the tokens they produced', async () => {
    const clientId = await newClient();
    const code = await authorize(clientId);
    const tokens = await exchange(clientId, code);

    await expect(exchange(clientId, code)).rejects.toMatchObject({ error: 'invalid_grant' });
    expect(await verifyAccessToken(tokens.access_token, RESOURCE)).toBeNull();
  });

  test('codes expire', async () => {
    const clientId = await newClient();
    const code = await authorize(clientId);
    memoryTables().codes[0].expiresAt = new Date(Date.now() - 1);

    await expect(exchange(clientId, code)).rejects.toMatchObject({ error: 'invalid_grant' });
  });

  test('a code only works for the client and redirect URI it was issued to', async () => {
    const clientId = await newClient();
    const otherClient = await newClient();
    const code = await authorize(clientId);

    await expect(exchange(otherClient, code)).rejects.toMatchObject({ error: 'invalid_grant' });

    const code2 = await authorize(clientId);
    await expect(
      handleTokenRequest(
        tokenForm({
          grant_type: 'authorization_code',
          code: code2,
          code_verifier: VERIFIER,
          client_id: clientId,
          redirect_uri: 'https://chatgpt.com/connector_platform_oauth_redirect',
        }),
        null,
      ),
    ).rejects.toMatchObject({ error: 'invalid_grant' });
  });

  test('rejects another resource', async () => {
    const clientId = await newClient();
    const code = await authorize(clientId);

    await expect(
      handleTokenRequest(
        tokenForm({
          grant_type: 'authorization_code',
          code,
          code_verifier: VERIFIER,
          client_id: clientId,
          resource: 'https://other.example/mcp',
        }),
        null,
      ),
    ).rejects.toMatchObject({ error: 'invalid_target' });
  });

  test('rejects unsupported grant types', async () => {
    await expect(
      handleTokenRequest(tokenForm({ grant_type: 'client_credentials' }), null),
    ).rejects.toMatchObject({ error: 'unsupported_grant_type' });
  });

  test('refresh rotates the refresh token', async () => {
    const clientId = await newClient();
    const first = await exchange(clientId, await authorize(clientId));
    const second = await refresh(clientId, first.refresh_token);

    expect(second.refresh_token).not.toBe(first.refresh_token);
    expect(second.access_token).not.toBe(first.access_token);
    expect(await verifyAccessToken(second.access_token, RESOURCE)).not.toBeNull();
  });

  test('reusing a rotated refresh token revokes the whole family', async () => {
    const clientId = await newClient();
    const first = await exchange(clientId, await authorize(clientId));
    const second = await refresh(clientId, first.refresh_token);

    await expect(refresh(clientId, first.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
    expect(await verifyAccessToken(second.access_token, RESOURCE)).toBeNull();
    await expect(refresh(clientId, second.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
  });

  test('expired refresh tokens and other clients are rejected', async () => {
    const clientId = await newClient();
    const otherClient = await newClient();
    const tokens = await exchange(clientId, await authorize(clientId));

    await expect(refresh(otherClient, tokens.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });

    memoryTables().tokens.find(row => row.type === 'refresh').expiresAt = new Date(Date.now() - 1);
    await expect(refresh(clientId, tokens.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
  });

  test('a deleted user can no longer refresh', async () => {
    const clientId = await newClient();
    const tokens = await exchange(clientId, await authorize(clientId));
    memoryTables().users[0].deletedAt = new Date();

    await expect(refresh(clientId, tokens.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
    expect(await verifyAccessToken(tokens.access_token, RESOURCE)).toBeNull();
  });
});

describe('access tokens', () => {
  test('verify carries the user and is audience-bound', async () => {
    const clientId = await newClient();
    const { access_token } = await exchange(clientId, await authorize(clientId));
    const verified = await verifyAccessToken(access_token, RESOURCE);

    expect(verified).toMatchObject({
      user: { id: USER.id, username: 'alice' },
      clientId,
      clientName: 'Claude',
      scopes: ['mcp'],
      resource: RESOURCE,
    });
    expect(verified?.expiresAt).toBeGreaterThan(Date.now() / 1000);
    expect(await verifyAccessToken(access_token, 'https://other.example/mcp')).toBeNull();
    expect(await verifyAccessToken('umcp_at_unknown', RESOURCE)).toBeNull();
    expect(await verifyAccessToken('umami_api_key', RESOURCE)).toBeNull();
  });

  test('expired access tokens are rejected', async () => {
    const clientId = await newClient();
    const { access_token } = await exchange(clientId, await authorize(clientId));
    memoryTables().tokens.find(row => row.type === 'access').expiresAt = new Date(Date.now() - 1);

    expect(await verifyAccessToken(access_token, RESOURCE)).toBeNull();
  });

  test('refresh tokens are not access tokens', async () => {
    const clientId = await newClient();
    const { refresh_token } = await exchange(clientId, await authorize(clientId));

    expect(await verifyAccessToken(refresh_token, RESOURCE)).toBeNull();
  });

  test('the API accepts them only for in-process MCP dispatch, never for blocked paths', async () => {
    const clientId = await newClient();
    const { access_token } = await exchange(clientId, await authorize(clientId));
    const request = (path: string, proof?: string) =>
      new Request(`${ISSUER}${path}`, {
        headers: {
          authorization: `Bearer ${access_token}`,
          ...(proof ? { [MCP_DISPATCH_PROOF_HEADER]: proof } : {}),
        },
      });

    expect(await checkMcpOAuthAuth(request('/api/websites'), access_token)).toBeNull();
    expect(await checkMcpOAuthAuth(request('/api/websites', 'forged'), access_token)).toBeNull();

    const proof = createDispatchProof(access_token);
    const auth = await checkMcpOAuthAuth(request('/api/websites', proof), access_token);
    expect(auth).toMatchObject({ authType: 'oauth', user: { id: USER.id, isAdmin: false } });

    expect(await checkMcpOAuthAuth(request('/api/me/api-keys', proof), access_token)).toBeNull();
    expect(await checkMcpOAuthAuth(request('/api/users', proof), access_token)).toBeNull();

    vi.stubEnv('MCP_OAUTH_ENABLED', '0');
    expect(await checkMcpOAuthAuth(request('/api/websites', proof), access_token)).toBeNull();
  });
});

describe('revocation (RFC 7009)', () => {
  test('revoking the refresh token ends the family', async () => {
    const clientId = await newClient();
    const tokens = await exchange(clientId, await authorize(clientId));

    await handleRevocationRequest(
      tokenForm({ token: tokens.refresh_token, client_id: clientId }),
      null,
    );

    expect(await verifyAccessToken(tokens.access_token, RESOURCE)).toBeNull();
    await expect(refresh(clientId, tokens.refresh_token)).rejects.toMatchObject({
      error: 'invalid_grant',
    });
  });

  test('clients cannot revoke other clients tokens; unknown tokens are ignored', async () => {
    const clientId = await newClient();
    const otherClient = await newClient();
    const tokens = await exchange(clientId, await authorize(clientId));

    await handleRevocationRequest(
      tokenForm({ token: tokens.access_token, client_id: otherClient }),
      null,
    );
    expect(await verifyAccessToken(tokens.access_token, RESOURCE)).not.toBeNull();

    await expect(
      handleRevocationRequest(tokenForm({ token: 'umcp_at_unknown', client_id: clientId }), null),
    ).resolves.toBeUndefined();
  });
});
