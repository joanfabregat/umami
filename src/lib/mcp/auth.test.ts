import { beforeEach, describe, expect, test, vi } from 'vitest';
import { checkApiKeyAuth } from '@/lib/auth';
import { authenticateMcpRequest, mcpAuthErrorResponse } from './auth';
import { verifyAccessToken } from './oauth/verify';

vi.mock('@/lib/auth', () => ({
  getBearerToken: (request: Request) => request.headers.get('authorization')?.split(' ')[1],
  checkApiKeyAuth: vi.fn(),
}));
vi.mock('@/lib/mcp/oauth/verify', () => ({ verifyAccessToken: vi.fn() }));

const checkApiKeyAuthMock = vi.mocked(checkApiKeyAuth);

function request(token?: string) {
  return new Request('https://analytics.example.com/mcp', {
    method: 'POST',
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });
}

beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv('CLOUD_MODE', '');
  checkApiKeyAuthMock.mockReset();
  vi.mocked(verifyAccessToken).mockReset();
});

describe('authenticateMcpRequest', () => {
  test('rejects missing tokens with an API key challenge', async () => {
    const result = await authenticateMcpRequest(request());
    const response = mcpAuthErrorResponse(result);

    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe(
      'Bearer realm="Umami MCP", error="invalid_request"',
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  test.each(['not-a-token', 'not-a-key'])(
    'rejects non-API-key credentials: %s',
    async token => {
      await expect(authenticateMcpRequest(request(token))).resolves.toMatchObject({
        ok: false,
        status: 401,
      });
      expect(checkApiKeyAuthMock).not.toHaveBeenCalled();
    },
  );

  test('accepts self-hosted API keys and preserves owner identity', async () => {
    checkApiKeyAuthMock.mockResolvedValue({
      token: 'umami_key',
      user: { id: 'user-1' },
      apiKey: { id: 'key-1', name: 'MCP' },
    } as never);

    await expect(authenticateMcpRequest(request('umami_key'))).resolves.toMatchObject({
      ok: true,
      userId: 'user-1',
      authInfo: {
        token: 'umami_key',
        clientId: 'api-key:key-1',
        scopes: [],
        extra: { userId: 'user-1', authType: 'api-key' },
      },
    });
  });

  test('rejects revoked or unknown keys', async () => {
    checkApiKeyAuthMock.mockResolvedValue(null);
    await expect(authenticateMcpRequest(request('umami_revoked'))).resolves.toMatchObject({
      ok: false,
      status: 401,
      error: 'invalid_token',
    });
  });

  test('rejects self-hosted keys in Cloud mode', async () => {
    vi.stubEnv('CLOUD_MODE', '1');
    await expect(authenticateMcpRequest(request('umami_key'))).resolves.toMatchObject({
      ok: false,
      status: 401,
    });
    expect(checkApiKeyAuthMock).not.toHaveBeenCalled();
  });
});

describe('authenticateMcpRequest with MCP_OAUTH_ENABLED=1', () => {
  const metadataUrl = 'https://analytics.example.com/.well-known/oauth-protected-resource/mcp';

  beforeEach(() => {
    vi.stubEnv('MCP_ENABLED', '1');
    vi.stubEnv('MCP_OAUTH_ENABLED', '1');
  });

  function oauthRequest(token?: string) {
    return new Request('https://analytics.example.com/mcp', {
      method: 'POST',
      headers: {
        host: 'analytics.example.com',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
    });
  }

  test('a 401 points clients at the protected resource metadata', async () => {
    const response = mcpAuthErrorResponse(await authenticateMcpRequest(oauthRequest()));

    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toBe(
      'Bearer realm="Umami MCP", error="invalid_request", ' +
        'error_description="Missing bearer token.", scope="mcp", ' +
        `resource_metadata="${metadataUrl}"`,
    );
  });

  test('accepts an access token issued for this endpoint', async () => {
    vi.mocked(verifyAccessToken).mockResolvedValue({
      token: 'umcp_at_token',
      user: { id: 'user-1', username: 'alice', role: 'user' },
      grantId: 'grant-1',
      clientId: 'umcp_client_1',
      clientName: 'Claude',
      scopes: ['mcp'],
      expiresAt: 2_000_000_000,
      resource: 'https://analytics.example.com/mcp',
    });

    await expect(authenticateMcpRequest(oauthRequest('umcp_at_token'))).resolves.toMatchObject({
      ok: true,
      userId: 'user-1',
      authInfo: {
        token: 'umcp_at_token',
        clientId: 'umcp_client_1',
        scopes: ['mcp'],
        expiresAt: 2_000_000_000,
        extra: { userId: 'user-1', authType: 'oauth', grantId: 'grant-1' },
      },
    });
    expect(verifyAccessToken).toHaveBeenCalledWith(
      'umcp_at_token',
      'https://analytics.example.com/mcp',
    );
  });

  test('rejects invalid access tokens with invalid_token and discovery', async () => {
    vi.mocked(verifyAccessToken).mockResolvedValue(null);
    const result = await authenticateMcpRequest(oauthRequest('umcp_at_bad'));

    expect(result).toMatchObject({ ok: false, error: 'invalid_token' });
    expect(mcpAuthErrorResponse(result).headers.get('www-authenticate')).toContain(
      `resource_metadata="${metadataUrl}"`,
    );
  });

  test('API keys keep working', async () => {
    checkApiKeyAuthMock.mockResolvedValue({
      token: 'umami_key',
      user: { id: 'user-1' },
      apiKey: { id: 'key-1', name: 'MCP' },
    } as never);

    await expect(authenticateMcpRequest(oauthRequest('umami_key'))).resolves.toMatchObject({
      ok: true,
      authInfo: { extra: { authType: 'api-key' } },
    });
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  test('OAuth tokens are ignored while OAuth is disabled', async () => {
    vi.stubEnv('MCP_OAUTH_ENABLED', '');
    const result = await authenticateMcpRequest(oauthRequest('umcp_at_token'));

    expect(result).toMatchObject({ ok: false, error: 'invalid_token' });
    expect(verifyAccessToken).not.toHaveBeenCalled();
    expect(mcpAuthErrorResponse(result).headers.get('www-authenticate')).not.toContain(
      'resource_metadata',
    );
  });
});
