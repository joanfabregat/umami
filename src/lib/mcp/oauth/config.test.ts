import { afterEach, describe, expect, test, vi } from 'vitest';
import {
  DEFAULT_REDIRECT_URIS,
  getClientMetadataHosts,
  getIssuer,
  getMcpResourceUrl,
  getProtectedResourceMetadataUrl,
  getRedirectUriAllowlist,
  isMcpOAuthEnabled,
  isSameResource,
  normalizeResource,
} from './config';

afterEach(() => vi.unstubAllEnvs());

const headers = (host: string, proto?: string) =>
  new Headers({ host, ...(proto ? { 'x-forwarded-proto': proto } : {}) });

describe('isMcpOAuthEnabled', () => {
  test.each([
    [undefined, undefined, false],
    ['1', undefined, false],
    ['1', '0', false],
    ['1', 'true', false],
    [undefined, '1', false],
    ['1', '1', true],
  ])('MCP_ENABLED=%s MCP_OAUTH_ENABLED=%s -> %s', (mcp, oauth, expected) => {
    vi.stubEnv('MCP_ENABLED', mcp);
    vi.stubEnv('MCP_OAUTH_ENABLED', oauth);
    expect(isMcpOAuthEnabled()).toBe(expected);
  });
});

describe('allowlists', () => {
  test('default redirect URIs are the Claude and ChatGPT callbacks', () => {
    vi.stubEnv('MCP_OAUTH_REDIRECT_URIS', '');
    expect(getRedirectUriAllowlist()).toEqual(DEFAULT_REDIRECT_URIS);
    expect(DEFAULT_REDIRECT_URIS).toContain('https://claude.ai/api/mcp/auth_callback');
  });

  test('MCP_OAUTH_REDIRECT_URIS replaces the defaults', () => {
    vi.stubEnv(
      'MCP_OAUTH_REDIRECT_URIS',
      'https://a.example/cb, http://localhost/callback\nhttps://b.example/cb',
    );
    expect(getRedirectUriAllowlist()).toEqual([
      'https://a.example/cb',
      'http://localhost/callback',
      'https://b.example/cb',
    ]);
  });

  test('client metadata hosts default to claude.ai and chatgpt.com; empty disables', () => {
    expect(getClientMetadataHosts()).toEqual(['claude.ai', 'chatgpt.com']);
    vi.stubEnv('MCP_OAUTH_CLIENT_METADATA_HOSTS', '');
    expect(getClientMetadataHosts()).toEqual([]);
    vi.stubEnv('MCP_OAUTH_CLIENT_METADATA_HOSTS', 'Example.COM');
    expect(getClientMetadataHosts()).toEqual(['example.com']);
  });
});

describe('URLs', () => {
  test('derives issuer and resource from the request', () => {
    const h = headers('analytics.example.com');
    expect(getIssuer(h)).toBe('https://analytics.example.com');
    expect(getMcpResourceUrl(h)).toBe('https://analytics.example.com/mcp');
    expect(getProtectedResourceMetadataUrl(h)).toBe(
      'https://analytics.example.com/.well-known/oauth-protected-resource/mcp',
    );
    expect(getIssuer(headers('localhost:3000'))).toBe('http://localhost:3000');
  });

  test('includes BASE_PATH', () => {
    vi.stubEnv('BASE_PATH', '/umami/');
    expect(getMcpResourceUrl(headers('example.com'))).toBe('https://example.com/umami/mcp');
  });

  test('MCP_OAUTH_BASE_URL pins the public URL regardless of request headers', () => {
    vi.stubEnv('MCP_OAUTH_BASE_URL', 'https://stats.example.com/');
    expect(getIssuer(headers('evil.example.net'))).toBe('https://stats.example.com');
    expect(getMcpResourceUrl(headers('evil.example.net'))).toBe('https://stats.example.com/mcp');
  });
});

describe('resource comparison', () => {
  test.each([
    ['https://Example.com/mcp', 'https://example.com/mcp', true],
    ['HTTPS://example.com/mcp/', 'https://example.com/mcp', true],
    ['https://example.com/mcp#x', 'https://example.com/mcp', true],
    ['https://example.com', 'https://example.com/', true],
    ['https://example.com/mcp', 'https://example.com/other', false],
    ['https://example.com:8443/mcp', 'https://example.com/mcp', false],
    ['http://example.com/mcp', 'https://example.com/mcp', false],
    ['not a url', 'https://example.com/mcp', false],
  ])('%s vs %s -> %s', (a, b, expected) => {
    expect(isSameResource(a, b)).toBe(expected);
  });

  test('normalizeResource returns null for invalid input', () => {
    expect(normalizeResource('::')).toBeNull();
  });
});
