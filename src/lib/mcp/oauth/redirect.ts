import { getRedirectUriAllowlist } from './config';

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isLoopback(url: URL) {
  return url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname);
}

/** Loopback redirect URIs match regardless of port (RFC 8252 section 7.3). */
function withoutLoopbackPort(value: string) {
  try {
    const url = new URL(value);

    if (isLoopback(url)) {
      url.port = '';
      return url.href;
    }
  } catch {
    // Not a URL: compared as is.
  }

  return value;
}

/** Whether `requested` matches the registered or allowlisted `pattern` exactly. */
export function matchesRedirectUri(pattern: string, requested: string) {
  if (pattern.includes('*')) {
    // One path segment, never a dot segment: `.` or `..` would resolve outside the pattern.
    const segment = '(?!\\.\\.?(?:[/?]|$))[A-Za-z0-9._~-]+';
    const source = pattern.split('*').map(escapeRegExp).join(segment);

    return new RegExp(`^${source}$`).test(requested);
  }

  if (pattern === requested) {
    return true;
  }

  try {
    if (isLoopback(new URL(pattern)) && isLoopback(new URL(requested))) {
      return withoutLoopbackPort(pattern) === withoutLoopbackPort(requested);
    }
  } catch {
    // Not URLs: only an exact match counts.
  }

  return false;
}

/** A redirect URI is usable only if it is a valid URL and the operator allowlisted it. */
export function isRedirectUriAllowed(uri: string, allowlist = getRedirectUriAllowlist()) {
  let url: URL;

  try {
    url = new URL(uri);
  } catch {
    return false;
  }

  if (url.hash || url.username || url.password) {
    return false;
  }

  if (url.protocol !== 'https:' && !isLoopback(url)) {
    return false;
  }

  // Reject dot segments, raw or percent-encoded: the browser would resolve them to another path.
  const path = uri.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/)[0];
  if (path.split('/').some(part => /^(?:\.|%2e){1,2}$/i.test(part))) {
    return false;
  }

  return allowlist.some(pattern => matchesRedirectUri(pattern, uri));
}
