import { MCP_OAUTH_SCOPE } from './config';

/**
 * There is one scope, `mcp`. Unknown scopes are dropped rather than rejected, so clients that
 * ask for extra scopes (e.g. `offline_access`) still connect; the granted scope is returned.
 */
export function resolveScope(_requested?: string | null) {
  return MCP_OAUTH_SCOPE;
}

export function scopeIncludes(granted: string, requested?: string | null) {
  if (!requested) {
    return true;
  }

  const allowed = new Set(granted.split(' '));

  return requested
    .split(' ')
    .filter(Boolean)
    .every(scope => allowed.has(scope) || scope === 'offline_access');
}
