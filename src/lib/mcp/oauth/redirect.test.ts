import { afterEach, describe, expect, test, vi } from 'vitest';
import { isRedirectUriAllowed, matchesRedirectUri } from './redirect';

afterEach(() => vi.unstubAllEnvs());

describe('matchesRedirectUri', () => {
  test('requires an exact match', () => {
    expect(matchesRedirectUri('https://a.example/cb', 'https://a.example/cb')).toBe(true);
    expect(matchesRedirectUri('https://a.example/cb', 'https://a.example/cb/')).toBe(false);
    expect(matchesRedirectUri('https://a.example/cb', 'https://a.example/cb?x=1')).toBe(false);
    expect(matchesRedirectUri('https://a.example/cb', 'https://A.example/cb')).toBe(false);
  });

  test('a wildcard matches exactly one path segment', () => {
    const pattern = 'https://chatgpt.com/connector/oauth/*';
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/abc_123')).toBe(true);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/a/b')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/a?x=1')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com.evil/connector/oauth/a')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/..')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/.')).toBe(false);
    expect(matchesRedirectUri(pattern, 'https://chatgpt.com/connector/oauth/..x')).toBe(true);
  });

  test('loopback redirect URIs ignore the port (RFC 8252)', () => {
    expect(matchesRedirectUri('http://localhost/callback', 'http://localhost:51234/callback')).toBe(
      true,
    );
    expect(matchesRedirectUri('http://127.0.0.1/callback', 'http://127.0.0.1:9/callback')).toBe(
      true,
    );
    expect(matchesRedirectUri('http://localhost/callback', 'http://localhost:1/other')).toBe(false);
    expect(matchesRedirectUri('https://a.example/cb', 'https://a.example:8443/cb')).toBe(false);
  });
});

describe('isRedirectUriAllowed', () => {
  test('defaults to the Claude and ChatGPT callbacks', () => {
    expect(isRedirectUriAllowed('https://claude.ai/api/mcp/auth_callback')).toBe(true);
    expect(isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect')).toBe(
      true,
    );
    expect(isRedirectUriAllowed('https://chatgpt.com/connector/oauth/cb_1')).toBe(true);
    expect(isRedirectUriAllowed('https://evil.example/api/mcp/auth_callback')).toBe(false);
  });

  test('rejects non-https, fragments, credentials and malformed URIs even if allowlisted', () => {
    const allowlist = [
      'http://example.com/cb',
      'https://a.example/cb#x',
      'https://u:p@a.example/cb',
      'nope',
    ];
    for (const uri of allowlist) {
      expect(isRedirectUriAllowed(uri, allowlist)).toBe(false);
    }
  });

  test('rejects dot segments, raw or percent-encoded, even if allowlisted', () => {
    for (const uri of [
      'https://chatgpt.com/connector/oauth/..',
      'https://a.example/x/../cb',
      'https://a.example/x/%2e%2E/cb',
      'https://a.example/./cb',
    ]) {
      expect(isRedirectUriAllowed(uri, [uri, 'https://chatgpt.com/connector/oauth/*'])).toBe(false);
    }
  });

  test('honours MCP_OAUTH_REDIRECT_URIS, including loopback entries', () => {
    vi.stubEnv('MCP_OAUTH_REDIRECT_URIS', 'http://localhost/callback');
    expect(isRedirectUriAllowed('http://localhost:33418/callback')).toBe(true);
    expect(isRedirectUriAllowed('https://claude.ai/api/mcp/auth_callback')).toBe(false);
  });
});
