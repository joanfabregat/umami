import { isMcpOAuthEnabled } from './config';
import { McpOAuthError, oauthErrorResponse, oauthJson, oauthNotFound } from './errors';

/** Reads an application/x-www-form-urlencoded body (token and revocation endpoints). */
export async function readForm(request: Request) {
  const type = request.headers.get('content-type') ?? '';

  if (!type.toLowerCase().includes('application/x-www-form-urlencoded')) {
    throw new McpOAuthError(
      'invalid_request',
      'Content-Type must be application/x-www-form-urlencoded.',
    );
  }

  const form = new URLSearchParams(await request.text());

  // RFC 6749 section 3.2: parameters must not be repeated.
  for (const key of new Set(form.keys())) {
    if (form.getAll(key).length > 1) {
      throw new McpOAuthError('invalid_request', `Parameter ${key} is repeated.`);
    }
  }

  return form;
}

/** Wraps an OAuth endpoint: 404 when the feature is off, OAuth error bodies on failure. */
export function oauthEndpoint(handler: (request: Request) => Promise<Response>) {
  return async (request: Request) => {
    if (!isMcpOAuthEnabled()) {
      return oauthNotFound();
    }

    try {
      return await handler(request);
    } catch (error) {
      return oauthErrorResponse(error);
    }
  };
}

export function metadataResponse(body: unknown) {
  return oauthJson(body, 200, { 'cache-control': 'public, max-age=300' });
}
