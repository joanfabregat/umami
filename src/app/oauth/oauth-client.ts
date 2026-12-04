import { getClientAuthToken } from '@/lib/client';

/** Calls the MCP OAuth endpoints (outside /api) with the browser's Umami session token. */
export async function oauthRequest(path: string, init: RequestInit = {}) {
  const token = getClientAuthToken();
  const headers = new Headers(init.headers);

  if (token) {
    headers.set('authorization', `Bearer ${token}`);
  }

  if (init.body) {
    headers.set('content-type', 'application/json');
  }

  const response = await fetch(`${process.env.basePath || ''}${path}`, { ...init, headers });
  let data: any = null;

  try {
    data = await response.json();
  } catch {
    // Empty or non-JSON body.
  }

  return { status: response.status, ok: response.ok, data };
}
