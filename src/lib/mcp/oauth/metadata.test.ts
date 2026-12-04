import { afterEach, describe, expect, test, vi } from 'vitest';
import { getAuthorizationServerMetadata, getProtectedResourceMetadata } from './metadata';

afterEach(() => vi.unstubAllEnvs());

const headers = new Headers({ host: 'analytics.example.com' });

describe('authorization server metadata (RFC 8414)', () => {
  test('advertises the endpoints and the MCP requirements', () => {
    expect(getAuthorizationServerMetadata(headers)).toEqual({
      issuer: 'https://analytics.example.com',
      authorization_endpoint: 'https://analytics.example.com/oauth/authorize',
      token_endpoint: 'https://analytics.example.com/oauth/token',
      revocation_endpoint: 'https://analytics.example.com/oauth/revoke',
      registration_endpoint: 'https://analytics.example.com/oauth/register',
      scopes_supported: ['mcp'],
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      revocation_endpoint_auth_methods_supported: [
        'none',
        'client_secret_post',
        'client_secret_basic',
      ],
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
      client_id_metadata_document_supported: true,
    });
  });

  test('drops registration and CIMD support when turned off', () => {
    vi.stubEnv('MCP_OAUTH_DYNAMIC_REGISTRATION', '0');
    vi.stubEnv('MCP_OAUTH_CLIENT_METADATA_HOSTS', '');
    const metadata = getAuthorizationServerMetadata(headers);

    expect(metadata).not.toHaveProperty('registration_endpoint');
    expect(metadata.client_id_metadata_document_supported).toBe(false);
  });
});

describe('protected resource metadata (RFC 9728)', () => {
  test('names the MCP endpoint and this server as its authorization server', () => {
    expect(getProtectedResourceMetadata(headers)).toEqual({
      resource: 'https://analytics.example.com/mcp',
      authorization_servers: ['https://analytics.example.com'],
      scopes_supported: ['mcp'],
      resource_name: 'Umami',
      bearer_methods_supported: ['header'],
    });
  });

  test('refuses a non-https issuer outside localhost', () => {
    vi.stubEnv('MCP_OAUTH_BASE_URL', 'http://analytics.example.com');
    expect(() => getProtectedResourceMetadata(headers)).toThrow();
    vi.stubEnv('MCP_OAUTH_BASE_URL', 'http://localhost:3000');
    expect(getProtectedResourceMetadata(headers).resource).toBe('http://localhost:3000/mcp');
  });
});
