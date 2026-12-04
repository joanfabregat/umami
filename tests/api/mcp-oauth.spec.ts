import { createHash, randomBytes } from 'node:crypto';
import type { ApiClient } from './client';
import { expect, test } from './fixtures';
import { dateRange } from './helpers/dates';

/*
 * End-to-end OAuth 2.1 flow for the embedded MCP endpoint (MCP_OAUTH_ENABLED=1):
 * discovery, dynamic client registration, authorization with PKCE (the calls the consent page
 * makes), code exchange, MCP tool calls, refresh rotation, revocation and app removal.
 * Skipped when the server runs with OAuth disabled.
 */

const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const MCP_HEADERS = {
  accept: 'application/json, text/event-stream',
  'mcp-protocol-version': '2026-07-28',
};

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

async function rpc(client: ApiClient, method: string, params: Record<string, unknown> = {}) {
  const response = await client
    .with({
      ...MCP_HEADERS,
      'mcp-method': method,
      ...(typeof params.name === 'string' ? { 'mcp-name': params.name } : {}),
    })
    .post('/mcp', {
      jsonrpc: '2.0',
      id: 1,
      method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientInfo': { name: 'umami-oauth-test', version: '1.0.0' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    });
  const body =
    response.body ??
    response.text
      .split('\n')
      .filter(line => line.startsWith('data:'))
      .map(line => JSON.parse(line.slice(5)))
      .find(message => message.id === 1);
  return { status: response.status, headers: response.headers, result: body?.result, body };
}

function form(api: ApiClient, path: string, params: Record<string, string>) {
  return api.with(FORM).post(path, new URLSearchParams(params).toString());
}

test.describe('MCP OAuth', () => {
  test.beforeEach(async ({ api }) => {
    const metadata = await api.get('/.well-known/oauth-authorization-server');
    test.skip(metadata.status === 404, 'MCP_OAUTH_ENABLED is not set on the server');
  });

  test('discovery starts from a 401 on /mcp', async ({ api }) => {
    const challenge = await api.with(MCP_HEADERS).post('/mcp', {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
      params: {},
    });
    expect(challenge.status).toBe(401);
    const header = challenge.headers['www-authenticate'];
    expect(header).toContain('scope="mcp"');
    const metadataUrl = new URL(/resource_metadata="([^"]+)"/.exec(header)?.[1] as string);
    expect(metadataUrl.pathname).toBe('/.well-known/oauth-protected-resource/mcp');

    const resource = await api.get(metadataUrl.pathname);
    expect(resource.status).toBe(200);
    expect(new URL(resource.body.resource).pathname).toBe('/mcp');
    const issuer = resource.body.authorization_servers[0];

    // Clients without the header fall back to the root location.
    const root = await api.get('/.well-known/oauth-protected-resource');
    expect(root.body).toEqual(resource.body);

    const server = await api.get('/.well-known/oauth-authorization-server');
    expect(server.status).toBe(200);
    expect(server.body).toMatchObject({
      issuer,
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    });
    expect(server.body.token_endpoint_auth_methods_supported).toContain('none');

    const page = await api.get('/oauth/authorize');
    expect(page.status).toBe(200);
    expect(page.headers['content-type']).toContain('text/html');
  });

  test('register, authorize with PKCE, exchange, call tools, refresh, revoke', async ({
    api,
    tokens,
    seed,
  }) => {
    const metadata = (await api.get('/.well-known/oauth-protected-resource/mcp')).body;
    const resource = metadata.resource as string;
    const issuer = metadata.authorization_servers[0] as string;
    const session = api.bearer(tokens.user);

    // 1. Dynamic client registration (RFC 7591).
    const registered = await api.post('/oauth/register', {
      client_name: 'OAuth integration test',
      redirect_uris: [CALLBACK],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
    });
    expect(registered.status, registered.text).toBe(201);
    const clientId = registered.body.client_id as string;

    // 2. Authorization request, as the consent page at /oauth/authorize sends it.
    const { verifier, challenge } = pkce();
    const query = {
      response_type: 'code',
      client_id: clientId,
      redirect_uri: CALLBACK,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'opaque-state',
      resource,
      scope: 'mcp',
    };
    const anonymous = await api.get('/oauth/consent', { params: query });
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.error).toBe('login_required');

    const withoutPkce = await session.get('/oauth/consent', {
      params: { ...query, code_challenge_method: 'plain' },
    });
    expect(withoutPkce.status).toBe(400);
    expect(new URL(withoutPkce.body.redirect).searchParams.get('error')).toBe('invalid_request');

    // What the consent page does when the user clicks Authorize.
    const issueCode = async (codeChallenge: string) => {
      const ticket = (
        await session.get('/oauth/consent', { params: { ...query, code_challenge: codeChallenge } })
      ).body.ticket;
      const response = await session.post('/oauth/consent', { ticket, approved: true });
      return new URL(response.body.redirect).searchParams.get('code') as string;
    };

    const consent = await session.get('/oauth/consent', { params: query });
    expect(consent.status, consent.text).toBe(200);
    expect(consent.body.client.name).toBe('OAuth integration test');
    expect(consent.body.redirectHost).toBe('claude.ai');

    const approved = await session.post('/oauth/consent', {
      ticket: consent.body.ticket,
      approved: true,
    });
    expect(approved.status, approved.text).toBe(200);
    const redirect = new URL(approved.body.redirect);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(CALLBACK);
    expect(redirect.searchParams.get('state')).toBe('opaque-state');
    expect(redirect.searchParams.get('iss')).toBe(issuer);
    const code = redirect.searchParams.get('code') as string;

    // 3. Code exchange with the PKCE verifier.
    const wrongVerifier = await form(api, '/oauth/token', {
      grant_type: 'authorization_code',
      code: await issueCode(challenge),
      code_verifier: pkce().verifier,
      client_id: clientId,
    });
    expect(wrongVerifier.status).toBe(400);
    expect(wrongVerifier.body.error).toBe('invalid_grant');

    const exchanged = await form(api, '/oauth/token', {
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: CALLBACK,
      resource,
    });
    expect(exchanged.status, exchanged.text).toBe(200);
    expect(exchanged.headers['cache-control']).toBe('no-store');
    expect(exchanged.body).toMatchObject({ token_type: 'Bearer', expires_in: 3600, scope: 'mcp' });
    const first = exchanged.body as { access_token: string; refresh_token: string };

    // 4. MCP with the access token: tools carry the user's own permissions.
    const mcp = api.bearer(first.access_token);
    const listed = await rpc(mcp, 'tools/list');
    expect(listed.status).toBe(200);
    expect(listed.result.tools.map(tool => tool.name)).toContain('list_websites');

    const range = {
      startAt: new Date(seed.range.startAt).toISOString(),
      endAt: new Date(dateRange(seed).endAt).toISOString(),
    };
    const own = await rpc(mcp, 'tools/call', {
      name: 'get_website_stats',
      arguments: { websiteId: seed.website2.id, ...range },
    });
    expect(own.result.isError).not.toBe(true);
    expect(own.result.structuredContent.current.pageviews).toBeGreaterThanOrEqual(
      seed.data.expectedWebsite2Pageviews,
    );
    const denied = await rpc(mcp, 'tools/call', {
      name: 'get_website_stats',
      arguments: { websiteId: seed.website.id, ...range },
    });
    expect(denied.result.isError).toBe(true);

    // The token is bound to /mcp: the REST API does not accept it.
    expect((await mcp.get('/api/websites')).status).toBe(401);
    expect((await mcp.get('/api/me')).status).toBe(401);

    // The code is single use.
    const replay = await form(api, '/oauth/token', {
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: clientId,
    });
    expect(replay.body.error).toBe('invalid_grant');
    // ...and replaying it revoked the tokens it produced.
    expect((await rpc(mcp, 'tools/list')).status).toBe(401);

    // 5. Fresh authorization, then refresh with rotation.
    const again = pkce();
    const code2 = await issueCode(again.challenge);
    const second = (
      await form(api, '/oauth/token', {
        grant_type: 'authorization_code',
        code: code2,
        code_verifier: again.verifier,
        client_id: clientId,
        resource,
      })
    ).body;
    const refreshed = await form(api, '/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: second.refresh_token,
      client_id: clientId,
      resource,
    });
    expect(refreshed.status, refreshed.text).toBe(200);
    expect(refreshed.body.refresh_token).not.toBe(second.refresh_token);
    const third = refreshed.body as { access_token: string; refresh_token: string };
    expect((await rpc(api.bearer(third.access_token), 'tools/list')).status).toBe(200);

    // 6. The app is listed in the user's settings.
    const grants = await session.get('/oauth/grants');
    expect(grants.status).toBe(200);
    const grant = grants.body.find(item => item.clientName === 'OAuth integration test');
    expect(grant).toBeTruthy();

    // 7. Revocation (RFC 7009) ends the token family.
    const revoked = await form(api, '/oauth/revoke', {
      token: third.refresh_token,
      client_id: clientId,
    });
    expect(revoked.status).toBe(200);
    expect((await rpc(api.bearer(third.access_token), 'tools/list')).status).toBe(401);
    const afterRevoke = await form(api, '/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: third.refresh_token,
      client_id: clientId,
    });
    expect(afterRevoke.body.error).toBe('invalid_grant');

    // 8. Removing the app in settings revokes everything it still holds.
    const last = pkce();
    const lastCode = await issueCode(last.challenge);
    const lastTokens = (
      await form(api, '/oauth/token', {
        grant_type: 'authorization_code',
        code: lastCode,
        code_verifier: last.verifier,
        client_id: clientId,
      })
    ).body;
    expect((await rpc(api.bearer(lastTokens.access_token), 'tools/list')).status).toBe(200);

    expect((await session.del(`/oauth/grants/${grant.id}`)).status).toBe(200);
    expect((await rpc(api.bearer(lastTokens.access_token), 'tools/list')).status).toBe(401);
    const listedAfter = await session.get('/oauth/grants');
    expect(listedAfter.body.find(item => item.id === grant.id)).toBeUndefined();
  });

  test('denial and foreign redirect URIs', async ({ api, tokens }) => {
    const session = api.bearer(tokens.user);
    const rejected = await api.post('/oauth/register', {
      redirect_uris: ['https://attacker.example/callback'],
      token_endpoint_auth_method: 'none',
    });
    expect(rejected.status).toBe(400);
    expect(rejected.body.error).toBe('invalid_redirect_uri');

    const { client_id } = (
      await api.post('/oauth/register', {
        redirect_uris: [CALLBACK],
        token_endpoint_auth_method: 'none',
      })
    ).body;
    const { challenge } = pkce();
    const params = {
      response_type: 'code',
      client_id,
      redirect_uri: CALLBACK,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 's',
    };

    const foreign = await session.get('/oauth/consent', {
      params: { ...params, redirect_uri: 'https://attacker.example/callback' },
    });
    expect(foreign.status).toBe(400);
    expect(foreign.body.redirect).toBeUndefined();

    const consent = await session.get('/oauth/consent', { params });
    const denied = await session.post('/oauth/consent', {
      ticket: consent.body.ticket,
      approved: false,
    });
    const redirect = new URL(denied.body.redirect);
    expect(redirect.searchParams.get('error')).toBe('access_denied');
    expect(redirect.searchParams.get('code')).toBeNull();

    // A consent ticket only works for the user it was shown to.
    const stolen = await api
      .bearer(tokens.viewer)
      .post('/oauth/consent', { ticket: consent.body.ticket, approved: true });
    expect(stolen.status).toBe(400);
  });
});
