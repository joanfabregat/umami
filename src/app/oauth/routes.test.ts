import { beforeEach, describe, expect, test, vi } from 'vitest';
import { GET as authServerMetadata } from '@/app/.well-known/oauth-authorization-server/route';
import { GET as resourceMetadata } from '@/app/.well-known/oauth-protected-resource/mcp/route';
import { GET as rootResourceMetadata } from '@/app/.well-known/oauth-protected-resource/route';
import { GET as consentGet, POST as consentPost } from '@/app/oauth/consent/route';
import { DELETE as grantDelete } from '@/app/oauth/grants/[grantId]/route';
import { GET as grantsGet } from '@/app/oauth/grants/route';
import { POST as register } from '@/app/oauth/register/route';
import { POST as revoke } from '@/app/oauth/revoke/route';
import { POST as token } from '@/app/oauth/token/route';
import { checkAuth } from '@/lib/auth';
import { resetMemoryStore } from '@/test/mcp-oauth-store';

vi.mock('@/lib/mcp/oauth/store', async () => {
  const { memoryStore } = await import('@/test/mcp-oauth-store');
  return { ...memoryStore, listUserGrants: vi.fn(async () => []) };
});
vi.mock('@/lib/auth', () => ({ checkAuth: vi.fn() }));

const BASE = 'https://analytics.example.com';
const json = (body: unknown) => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv('APP_SECRET', 'test-secret');
  vi.stubEnv('MCP_ENABLED', '1');
  vi.stubEnv('MCP_OAUTH_ENABLED', '1');
  vi.mocked(checkAuth).mockReset();
  resetMemoryStore();
});

describe('feature flag', () => {
  test.each([
    ['MCP_OAUTH_ENABLED unset', { MCP_OAUTH_ENABLED: '' }],
    ['MCP disabled', { MCP_ENABLED: '' }],
  ])('every OAuth endpoint is a 404 with %s', async (_name, env) => {
    for (const [key, value] of Object.entries(env)) {
      vi.stubEnv(key, value);
    }

    const responses = await Promise.all([
      authServerMetadata(new Request(`${BASE}/.well-known/oauth-authorization-server`)),
      resourceMetadata(new Request(`${BASE}/.well-known/oauth-protected-resource/mcp`)),
      rootResourceMetadata(new Request(`${BASE}/.well-known/oauth-protected-resource`)),
      register(new Request(`${BASE}/oauth/register`, json({}))),
      token(new Request(`${BASE}/oauth/token`, { method: 'POST' })),
      revoke(new Request(`${BASE}/oauth/revoke`, { method: 'POST' })),
      consentGet(new Request(`${BASE}/oauth/consent`)),
      consentPost(new Request(`${BASE}/oauth/consent`, json({}))),
      grantsGet(new Request(`${BASE}/oauth/grants`)),
      grantDelete(new Request(`${BASE}/oauth/grants/x`, { method: 'DELETE' }), {
        params: Promise.resolve({ grantId: 'x' }),
      }),
    ]);

    expect(responses.map(response => response.status)).toEqual(Array(10).fill(404));
    expect(checkAuth).not.toHaveBeenCalled();
  });
});

describe('metadata endpoints', () => {
  test('serve JSON with CORS', async () => {
    const response = await resourceMetadata(
      new Request(`${BASE}/.well-known/oauth-protected-resource/mcp`, {
        headers: { host: 'analytics.example.com' },
      }),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('access-control-allow-origin')).toBe('*');
    expect(await response.json()).toMatchObject({ resource: `${BASE}/mcp` });
  });

  test('are only shared-cacheable when the base URL is pinned', async () => {
    const get = () =>
      authServerMetadata(
        new Request(`${BASE}/.well-known/oauth-authorization-server`, {
          headers: { host: 'analytics.example.com' },
        }),
      );

    expect((await get()).headers.get('cache-control')).toBe('private, no-store');
    vi.stubEnv('MCP_OAUTH_BASE_URL', BASE);
    expect((await get()).headers.get('cache-control')).toBe('public, max-age=300');
  });
});

describe('register', () => {
  test('returns 201 with the client', async () => {
    const response = await register(
      new Request(
        `${BASE}/oauth/register`,
        json({
          redirect_uris: ['https://claude.ai/api/mcp/auth_callback'],
          token_endpoint_auth_method: 'none',
        }),
      ),
    );

    expect(response.status).toBe(201);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.json()).toHaveProperty('client_id');
  });

  test('returns RFC 7591 errors', async () => {
    const response = await register(
      new Request(`${BASE}/oauth/register`, json({ redirect_uris: ['https://evil.example/cb'] })),
    );

    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_redirect_uri' });
  });

  test('can be turned off', async () => {
    vi.stubEnv('MCP_OAUTH_DYNAMIC_REGISTRATION', '0');
    const response = await register(new Request(`${BASE}/oauth/register`, json({})));
    expect(response.status).toBe(404);
  });
});

describe('token', () => {
  test('requires a form body', async () => {
    const response = await token(new Request(`${BASE}/oauth/token`, json({})));

    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_request' });
  });

  test('rejects repeated parameters', async () => {
    const response = await token(
      new Request(`${BASE}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=authorization_code&code=a&code=b',
      }),
    );

    expect(await response.json()).toMatchObject({ error: 'invalid_request' });
  });

  test('unknown clients get 401 invalid_client', async () => {
    const response = await token(
      new Request(`${BASE}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=authorization_code&code=a&client_id=nope',
      }),
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ error: 'invalid_client' });
  });
});

describe('consent and grants need a browser session', () => {
  test.each([
    ['no auth', null],
    ['an API key', { user: { id: 'u' }, authType: 'api-key' }],
    ['an OAuth token', { user: { id: 'u' }, authType: 'oauth' }],
    ['a share token', { user: null, authType: 'share' }],
  ])('rejects %s', async (_name, auth) => {
    vi.mocked(checkAuth).mockResolvedValue(auth as any);

    const consent = await consentPost(new Request(`${BASE}/oauth/consent`, json({ ticket: 'x' })));
    const grants = await grantsGet(new Request(`${BASE}/oauth/grants`));

    expect(consent.status).toBe(401);
    expect(grants.status).toBe(401);
    expect(await consent.json()).toMatchObject({ error: 'login_required' });
    expect(consent.headers.get('www-authenticate')).toBeNull();
  });

  test('rejects sessions still waiting for 2FA enrollment', async () => {
    vi.mocked(checkAuth).mockResolvedValue({
      user: { id: 'u' },
      authType: 'session',
      twoFactorSetupPending: true,
    } as any);

    expect((await grantsGet(new Request(`${BASE}/oauth/grants`))).status).toBe(403);
  });

  test('lists grants for a session', async () => {
    vi.mocked(checkAuth).mockResolvedValue({ user: { id: 'u' }, authType: 'session' } as any);
    const response = await grantsGet(new Request(`${BASE}/oauth/grants`));

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual([]);
  });

  test('a bad request is reported before asking the user to sign in', async () => {
    const response = await consentGet(new Request(`${BASE}/oauth/consent?client_id=nope`));

    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_client' });
    expect(checkAuth).not.toHaveBeenCalled();
  });

  test('deleting an unknown grant is a 404', async () => {
    vi.mocked(checkAuth).mockResolvedValue({ user: { id: 'u' }, authType: 'session' } as any);
    const id = '11111111-1111-4111-8111-111111111111';
    const response = await grantDelete(new Request(`${BASE}/oauth/grants/${id}`), {
      params: Promise.resolve({ grantId: id }),
    });

    expect(response.status).toBe(404);
  });
});
