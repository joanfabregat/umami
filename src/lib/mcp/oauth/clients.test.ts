import { beforeEach, describe, expect, test, vi } from 'vitest';
import { memoryTables, resetMemoryStore } from '@/test/mcp-oauth-store';
import {
  authenticateClient,
  clearClientMetadataFailures,
  getClient,
  registerClient,
  resolveRedirectUri,
} from './clients';
import { McpOAuthError } from './errors';
import { hashCredential } from './tokens';

vi.mock('@/lib/mcp/oauth/store', async () => (await import('@/test/mcp-oauth-store')).memoryStore);

const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';
const CIMD_URL = 'https://claude.ai/oauth/mcp-oauth-client-metadata';

beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv('APP_SECRET', 'test-secret');
  resetMemoryStore();
  clearClientMetadataFailures();
});

async function expectOAuthError(promise: Promise<unknown>, error: string) {
  await expect(promise).rejects.toBeInstanceOf(McpOAuthError);
  await expect(promise).rejects.toMatchObject({ error });
}

describe('registerClient (RFC 7591)', () => {
  test('registers a public client and stores no secret', async () => {
    const result = await registerClient({
      client_name: 'Claude',
      redirect_uris: [CLAUDE],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
    });

    expect(result).toMatchObject({
      client_name: 'Claude',
      redirect_uris: [CLAUDE],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      scope: 'mcp',
    });
    expect(result.client_id).toMatch(/^umcp_client_/);
    expect(result).not.toHaveProperty('client_secret');
    expect(memoryTables().clients[0].clientSecretHash).toBeNull();
  });

  test('issues a secret for confidential clients and stores only its hash', async () => {
    const result = await registerClient({ redirect_uris: [CLAUDE] });

    expect(result.token_endpoint_auth_method).toBe('client_secret_basic');
    expect(result.client_secret).toMatch(/^umcp_cs_/);
    expect(result.client_secret_expires_at).toBe(0);
    const stored = memoryTables().clients[0];
    expect(stored.clientSecretHash).toBe(hashCredential(result.client_secret as string));
    expect(JSON.stringify(stored)).not.toContain(result.client_secret);
  });

  test('rejects redirect URIs that are not allowlisted', async () => {
    await expectOAuthError(
      registerClient({ redirect_uris: ['https://evil.example/cb'] }),
      'invalid_redirect_uri',
    );
    expect(memoryTables().clients).toHaveLength(0);
  });

  test.each([
    [{}],
    [{ redirect_uris: [] }],
    [{ redirect_uris: [CLAUDE], token_endpoint_auth_method: 'private_key_jwt' }],
    [{ redirect_uris: [CLAUDE], grant_types: ['client_credentials'] }],
    [{ redirect_uris: [CLAUDE], grant_types: ['refresh_token'] }],
    [{ redirect_uris: [CLAUDE], response_types: ['token'] }],
    [{ redirect_uris: [CLAUDE], client_uri: 'javascript:alert(1)' }],
  ])('rejects invalid metadata %j', async body => {
    await expectOAuthError(registerClient(body), 'invalid_client_metadata');
  });

  test('prunes abandoned registrations', async () => {
    await registerClient({ redirect_uris: [CLAUDE] });
    memoryTables().clients[0].createdAt = new Date(Date.now() - 8 * 24 * 3600 * 1000);
    await registerClient({ redirect_uris: [CLAUDE] });
    expect(memoryTables().clients).toHaveLength(1);
  });
});

describe('client ID metadata documents', () => {
  const document = {
    client_id: CIMD_URL,
    client_name: 'Claude',
    client_uri: 'https://claude.ai',
    redirect_uris: [CLAUDE],
    token_endpoint_auth_method: 'none',
  };
  const fetchReturning = (body: unknown, status = 200) =>
    vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;

  test('fetches, validates and caches the document', async () => {
    const fetchImpl = fetchReturning(document);
    const client = await getClient(CIMD_URL, fetchImpl);

    expect(client).toMatchObject({
      clientId: CIMD_URL,
      clientName: 'Claude',
      redirectUris: [CLAUDE],
      tokenEndpointAuthMethod: 'none',
    });
    expect(fetchImpl).toHaveBeenCalledWith(
      CIMD_URL,
      expect.objectContaining({ redirect: 'error' }),
    );

    await getClient(CIMD_URL, fetchImpl);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  test('only fetches from allowed hosts', async () => {
    const fetchImpl = fetchReturning(document);
    await expectOAuthError(
      getClient('https://evil.example/client.json', fetchImpl),
      'invalid_client',
    );
    vi.stubEnv('MCP_OAUTH_CLIENT_METADATA_HOSTS', '');
    await expectOAuthError(getClient(CIMD_URL, fetchImpl), 'invalid_client');
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  test.each([
    ['a client_id mismatch', { ...document, client_id: 'https://claude.ai/other' }],
    ['missing redirect URIs', { ...document, redirect_uris: [] }],
    ['a confidential client', { ...document, token_endpoint_auth_method: 'private_key_jwt' }],
  ])('rejects %s', async (_name, body) => {
    await expectOAuthError(getClient(CIMD_URL, fetchReturning(body)), 'invalid_client');
  });

  test('remembers a failed lookup instead of fetching again', async () => {
    const fetchImpl = fetchReturning({}, 404);
    await expectOAuthError(getClient(CIMD_URL, fetchImpl), 'invalid_client');
    await expectOAuthError(getClient(CIMD_URL, fetchImpl), 'invalid_client');
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  test('stops reading a document larger than 64 KB', async () => {
    const big = { ...document, client_name: 'x'.repeat(70 * 1024) };
    await expectOAuthError(getClient(CIMD_URL, fetchReturning(big)), 'invalid_client');
  });

  test('rejects HTTP errors and malformed URLs', async () => {
    await expectOAuthError(getClient(CIMD_URL, fetchReturning({}, 404)), 'invalid_client');
    await expectOAuthError(
      getClient('https://claude.ai/', fetchReturning(document)),
      'invalid_client',
    );
    await expectOAuthError(
      getClient('https://claude.ai/a/../b', fetchReturning(document)),
      'invalid_client',
    );
  });
});

describe('redirect URIs and client authentication', () => {
  test('a redirect URI must be registered and allowlisted', async () => {
    const { client_id } = await registerClient({
      redirect_uris: [CLAUDE],
      token_endpoint_auth_method: 'none',
    });
    const client = await getClient(client_id);

    expect(resolveRedirectUri(client, CLAUDE)).toBe(CLAUDE);
    expect(resolveRedirectUri(client, `${CLAUDE}/`)).toBeNull();
    expect(
      resolveRedirectUri(client, 'https://chatgpt.com/connector_platform_oauth_redirect'),
    ).toBeNull();

    // Removing it from the allowlist later blocks it even though it is registered.
    vi.stubEnv('MCP_OAUTH_REDIRECT_URIS', 'https://other.example/cb');
    expect(resolveRedirectUri(client, CLAUDE)).toBeNull();
  });

  test('unknown clients are rejected', async () => {
    await expectOAuthError(getClient('umcp_client_nope'), 'invalid_client');
    await expectOAuthError(getClient(undefined), 'invalid_client');
  });

  test('public clients authenticate with client_id alone', async () => {
    const { client_id } = await registerClient({
      redirect_uris: [CLAUDE],
      token_endpoint_auth_method: 'none',
    });
    const client = await authenticateClient(new URLSearchParams({ client_id }), null);
    expect(client.clientId).toBe(client_id);
  });

  test('confidential clients need their secret, by Basic auth or in the body', async () => {
    const { client_id, client_secret } = await registerClient({ redirect_uris: [CLAUDE] });
    const basic = `Basic ${Buffer.from(`${client_id}:${client_secret}`).toString('base64')}`;

    await expect(authenticateClient(new URLSearchParams(), basic)).resolves.toMatchObject({
      clientId: client_id,
    });
    await expect(
      authenticateClient(
        new URLSearchParams({ client_id, client_secret: client_secret as string }),
        null,
      ),
    ).resolves.toMatchObject({ clientId: client_id });
    await expectOAuthError(
      authenticateClient(new URLSearchParams({ client_id, client_secret: 'wrong' }), null),
      'invalid_client',
    );
    await expectOAuthError(
      authenticateClient(new URLSearchParams({ client_id }), null),
      'invalid_client',
    );
    await expectOAuthError(
      authenticateClient(new URLSearchParams({ client_id: 'other' }), basic),
      'invalid_client',
    );
  });
});
